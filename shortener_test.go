package shortener_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	shortener "github.com/kitze/laravel-go-shortener"
)

func TestResolvePathMultiSegmentAndPreserved(t *testing.T) {
	t.Parallel()

	// Single slug
	rp, ok := shortener.ResolvePath("/launch-day")
	if !ok || rp.Address != "launch-day" || rp.Source != "" || rp.HasPlus {
		t.Fatalf("unexpected single slug parse: %+v ok=%v", rp, ok)
	}

	// Multi-segment channel prefix: /x/yt/slug
	rp, ok = shortener.ResolvePath("/X/YT/my-slug/")
	if !ok || rp.Address != "my-slug" || rp.Source != "x/yt" || len(rp.Prefixes) != 2 {
		t.Fatalf("unexpected multi-segment parse: %+v ok=%v", rp, ok)
	}

	// Trailing "+" info suffix
	rp, ok = shortener.ResolvePath("/ig/promo+")
	if !ok || rp.Address != "promo" || rp.Source != "ig" || !rp.HasPlus {
		t.Fatalf("unexpected trailing plus parse: %+v ok=%v", rp, ok)
	}

	// Preserved single-segment path must be rejected by default
	if _, ok := shortener.ResolvePath("/admin"); ok {
		t.Fatal("expected preserved path /admin to be rejected")
	}
	if _, ok := shortener.ResolvePath("/settings"); ok {
		t.Fatal("expected preserved path /settings to be rejected")
	}

	// Exceeding max prefix depth (4) rejected
	if _, ok := shortener.ResolvePath("/a/b/c/d/e/slug"); ok {
		t.Fatal("expected >4 prefix segments to be rejected")
	}
	// Exactly 4 prefix segments accepted
	rp, ok = shortener.ResolvePath("/a/b/c/d/slug")
	if !ok || rp.Source != "a/b/c/d" || rp.Address != "slug" {
		t.Fatalf("expected 4 prefix segments accepted, got %+v ok=%v", rp, ok)
	}

	// Empty / root path rejected
	if _, ok := shortener.ResolvePath("/"); ok {
		t.Fatal("expected root path to be rejected")
	}
}

func TestBuildTargetAndSafeRedirectValidation(t *testing.T) {
	t.Parallel()

	// Target-wins query parameter merge + utm_source injection from channel prefix
	incoming := url.Values{
		"ref":          {"override-attempt"},
		"utm_campaign": {"spring"},
	}
	got := shortener.BuildTarget("https://example.com/pricing?ref=original#plans", incoming, "x/yt")
	parsed, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse merged URL: %v", err)
	}
	if parsed.Query().Get("ref") != "original" {
		t.Fatalf("target param must win: got ref=%q", parsed.Query().Get("ref"))
	}
	if parsed.Query().Get("utm_campaign") != "spring" {
		t.Fatalf("incoming param must merge: got utm_campaign=%q", parsed.Query().Get("utm_campaign"))
	}
	if parsed.Query().Get("utm_source") != "x/yt" {
		t.Fatalf("source prefix must populate utm_source: got %q", parsed.Query().Get("utm_source"))
	}
	if parsed.Fragment != "plans" {
		t.Fatalf("fragment must be preserved: got %q", parsed.Fragment)
	}

	// Existing target utm_source MUST win over path prefix
	got2 := shortener.BuildTarget("https://example.com/?utm_source=newsletter", nil, "x")
	p2, _ := url.Parse(got2)
	if p2.Query().Get("utm_source") != "newsletter" {
		t.Fatalf("existing utm_source must win: got %q", p2.Query().Get("utm_source"))
	}

	// Safe redirect validation rejects dangerous schemes, CRLF, protocol-relative, private IPs
	unsafeURLs := []string{
		"javascript:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"vbscript:msgbox(1)",
		"//evil.com/phish",
		"https://example.com/ok\r\nSet-Cookie: evil=1",
		"http://127.0.0.1/admin",
		"http://10.0.0.5/internal",
		"http://169.254.169.254/latest/meta-data/",
		"http://192.168.1.1/",
		"http://localhost:8080/",
		"",
	}
	for _, bad := range unsafeURLs {
		if _, err := shortener.BuildSafeTarget(bad, nil, "x"); err == nil {
			t.Errorf("expected BuildSafeTarget(%q) to fail", bad)
		}
	}

	// Valid public URL succeeds
	safe, err := shortener.BuildSafeTarget("https://kitze.io/apps", url.Values{"foo": {"bar"}}, "yt")
	if err != nil || !strings.Contains(safe, "utm_source=yt") || !strings.Contains(safe, "foo=bar") {
		t.Fatalf("BuildSafeTarget valid = (%q, %v)", safe, err)
	}

	// Custom non-web scheme (mailto:) allowed only when explicitly opted in
	if err := shortener.ValidateRedirectURL("mailto:hi@example.com"); err == nil {
		t.Fatal("expected mailto: rejected by default")
	}
	if err := shortener.ValidateRedirectURL("mailto:hi@example.com", shortener.ValidationOptions{AllowCustomSchemes: true}); err != nil {
		t.Fatalf("expected mailto: allowed with AllowCustomSchemes: %v", err)
	}
	// javascript: MUST remain rejected even with AllowCustomSchemes
	if err := shortener.ValidateRedirectURL("javascript:alert(1)", shortener.ValidationOptions{AllowCustomSchemes: true}); err == nil {
		t.Fatal("javascript: must ALWAYS be rejected")
	}
}

func TestHostGateMiddlewareAdminHostsAndCSP(t *testing.T) {
	t.Parallel()

	adminHits := 0
	publicHits := 0

	adminApp := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		adminHits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("admin-ok:" + r.URL.Path))
	})
	publicHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !shortener.IsPublicHost(r.Context()) {
			t.Error("expected IsPublicHost(ctx) == true in PublicHandler")
		}
		publicHits++
		http.Redirect(w, r, "https://example.com", http.StatusFound)
	})

	mw := shortener.HostGateMiddleware(shortener.HostGateConfig{
		AdminHosts:    shortener.ParseAdminHosts("admin.ktz.sh, Panel.KTZ.sh:8080"),
		PublicHandler: publicHandler,
	})
	h := mw(adminApp)

	// 1. Admin host with port reaches adminApp cleanly
	reqAdmin := httptest.NewRequest(http.MethodPost, "https://admin.ktz.sh:443/api/links", nil)
	recAdmin := httptest.NewRecorder()
	h.ServeHTTP(recAdmin, reqAdmin)
	if recAdmin.Code != http.StatusOK || adminHits != 1 {
		t.Fatalf("admin host failed: code=%d hits=%d", recAdmin.Code, adminHits)
	}

	// 2. Public short host valid GET shortlink -> strict CSP + public redirect
	reqPub := httptest.NewRequest(http.MethodGet, "https://ktz.sh/x/yt/promo", nil)
	recPub := httptest.NewRecorder()
	h.ServeHTTP(recPub, reqPub)
	if recPub.Code != http.StatusFound || publicHits != 1 {
		t.Fatalf("public shortlink failed: code=%d hits=%d", recPub.Code, publicHits)
	}
	if csp := recPub.Header().Get("Content-Security-Policy"); csp != shortener.DefaultPublicCSP {
		t.Fatalf("CSP = %q, want %q", csp, shortener.DefaultPublicCSP)
	}
	if recPub.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("expected nosniff security header")
	}

	// 3. Public host POST /api/links -> 404 + strict CSP, adminApp NOT invoked!
	reqPost := httptest.NewRequest(http.MethodPost, "https://ktz.sh/api/links", nil)
	recPost := httptest.NewRecorder()
	h.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusNotFound || adminHits != 1 {
		t.Fatalf("public host POST should 404: code=%d adminHits=%d", recPost.Code, adminHits)
	}
	if recPost.Header().Get("Content-Security-Policy") != shortener.DefaultPublicCSP {
		t.Fatal("expected strict CSP on 404 response from public host")
	}

	// 4. Public host disallowed path (too deep / dotfile) -> 404
	reqDeep := httptest.NewRequest(http.MethodGet, "https://ktz.sh/.env", nil)
	recDeep := httptest.NewRecorder()
	h.ServeHTTP(recDeep, reqDeep)
	if recDeep.Code != http.StatusNotFound || publicHits != 1 {
		t.Fatalf("public host /.env should 404: code=%d publicHits=%d", recDeep.Code, publicHits)
	}
}

func TestUABrowserOSDeviceReferrerAndCountryParser(t *testing.T) {
	t.Parallel()

	cases := []struct {
		ua      string
		browser string
		os      string
		device  string
		isBot   bool
	}{
		{
			ua:      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
			browser: "chrome", os: "macos", device: "desktop", isBot: false,
		},
		{
			ua:      "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
			browser: "safari", os: "ios", device: "mobile", isBot: false,
		},
		{
			ua:      "Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
			browser: "safari", os: "ios", device: "tablet", isBot: false,
		},
		{
			ua:      "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Mobile Safari/537.36",
			browser: "chrome", os: "android", device: "mobile", isBot: false,
		},
		{
			ua:      "Mozilla/5.0 (Linux; Android 14; SM-X910) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
			browser: "chrome", os: "android", device: "tablet", isBot: false,
		},
		{
			ua:      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 Edg/128.0.0.0",
			browser: "edge", os: "windows", device: "desktop", isBot: false,
		},
		{
			ua:      "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0",
			browser: "firefox", os: "linux", device: "desktop", isBot: false,
		},
		{
			ua:      "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
			browser: "other", os: "other", device: "bot", isBot: true,
		},
		{
			ua:      "curl/8.7.1",
			browser: "other", os: "other", device: "bot", isBot: true,
		},
	}

	for _, tc := range cases {
		info := shortener.ParseUserAgent(tc.ua)
		if info.Browser != tc.browser || info.OS != tc.os || info.Device != tc.device || info.IsBot != tc.isBot {
			t.Errorf("ParseUserAgent(%q) = %+v, want browser=%s os=%s device=%s bot=%v",
				tc.ua, info, tc.browser, tc.os, tc.device, tc.isBot)
		}
	}

	if got := shortener.ParseReferrer("https://www.news.ycombinator.com/item?id=1"); got != "news.ycombinator.com" {
		t.Fatalf("ParseReferrer = %q", got)
	}
	if got := shortener.ParseReferrerEscaped("https://www.news.ycombinator.com/item?id=1"); got != "news[dot]ycombinator[dot]com" {
		t.Fatalf("ParseReferrerEscaped = %q", got)
	}
	if got := shortener.ParseReferrer(""); got != "Direct" {
		t.Fatalf("empty referrer = %q", got)
	}
	if got := shortener.ParseCountry("de"); got != "DE" {
		t.Fatalf("ParseCountry(de) = %q", got)
	}
	if got := shortener.ParseCountry("XX"); got != "Unknown" {
		t.Fatalf("ParseCountry(XX) = %q", got)
	}
}

func TestVisitQueueGracefulDrainAndHourlyRollup(t *testing.T) {
	t.Parallel()

	agg := shortener.NewRollupAggregator()
	var errCount atomic.Int32
	queue := shortener.NewVisitQueue(agg, shortener.VisitQueueConfig{
		Workers:    4,
		BufferSize: 8,
		OnError: func(_ shortener.ParsedVisit, _ error) {
			errCount.Add(1)
		},
	})

	baseTime := time.Date(2026, 12, 7, 14, 15, 0, 0, time.UTC)

	// Bot should be skipped automatically
	if accepted := queue.Enqueue(shortener.VisitEvent{
		LinkID:    "lnk_1",
		UserAgent: "Twitterbot/1.0",
		Timestamp: baseTime,
	}); accepted {
		t.Fatal("expected Twitterbot to be skipped")
	}

	// Enqueue 50 human visits across two different hours concurrently
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ts := baseTime
			ua := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/128.0.0.0 Safari/537.36"
			src := "x"
			if i%2 == 0 {
				ts = baseTime.Add(-2 * time.Hour)
				ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) Mobile/15E148 Safari/604.1"
				src = "yt"
			}
			queue.Enqueue(shortener.VisitEvent{
				LinkID:    "lnk_1",
				UserAgent: ua,
				Country:   "US",
				Referrer:  "https://www.github.com/kitze",
				Source:    src,
				Timestamp: ts,
			})
		}(i)
	}
	wg.Wait()

	// Graceful drain via Close
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := queue.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Post-close Enqueue must return false
	if queue.Enqueue(shortener.VisitEvent{LinkID: "lnk_1"}) {
		t.Fatal("expected Enqueue after Close to return false")
	}

	qStats := queue.Stats()
	if qStats.Processed != 50 || qStats.SkippedBots != 1 || qStats.Errors != 0 || errCount.Load() != 0 {
		t.Fatalf("unexpected queue stats: %+v", qStats)
	}

	buckets := agg.Buckets("lnk_1")
	if len(buckets) != 2 {
		t.Fatalf("expected 2 hourly buckets, got %d", len(buckets))
	}
	if buckets[0].Total != 25 || buckets[1].Total != 25 {
		t.Fatalf("expected 25 visits per hour bucket, got %d and %d", buckets[0].Total, buckets[1].Total)
	}

	// JSON rollup export round-trip
	rawJSON, err := json.Marshal(agg)
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	var exported map[string][]shortener.HourlyBucket
	if err := json.Unmarshal(rawJSON, &exported); err != nil || len(exported["lnk_1"]) != 2 {
		t.Fatalf("unmarshal exported rollups: err=%v len=%d", err, len(exported["lnk_1"]))
	}

	// Verify 24h/7d/30d/12m stats aggregation
	stats := agg.Stats("lnk_1", baseTime.Add(10*time.Minute))
	if stats.LastDay.Total != 50 || stats.LastWeek.Total != 50 || stats.LastMonth.Total != 50 || stats.LastYear.Total != 50 {
		t.Fatalf("unexpected totals: day=%d week=%d month=%d year=%d",
			stats.LastDay.Total, stats.LastWeek.Total, stats.LastMonth.Total, stats.LastYear.Total)
	}
	if len(stats.LastDay.Views) != 24 || len(stats.LastWeek.Views) != 7 || len(stats.LastMonth.Views) != 30 || len(stats.LastYear.Views) != 12 {
		t.Fatal("unexpected period view bucket lengths")
	}
	if len(stats.LastDay.Stats.Source) != 2 || stats.LastDay.Stats.Source[0].Value != 25 {
		t.Fatalf("unexpected source breakdown: %+v", stats.LastDay.Stats.Source)
	}
}

func TestRedirectHandlerAndLaravelPackage(t *testing.T) {
	t.Parallel()

	expired := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	links := map[string]*shortener.Link{
		"go-launch": {
			ID:      "lnk_go",
			Address: "go-launch",
			Target:  "https://example.com/product?plan=pro",
		},
		"old": {
			ID:        "lnk_old",
			Address:   "old",
			Target:    "https://example.com/expired",
			ExpiresAt: &expired,
		},
		"bad": {
			ID:      "lnk_bad",
			Address: "bad",
			Target:  "javascript:alert(1)",
		},
	}

	resolver := shortener.LinkResolverFunc(func(_ context.Context, _, addr string) (*shortener.Link, error) {
		if addr == "boom" {
			return nil, errors.New("db down")
		}
		return links[addr], nil
	})

	env := config.NewEnv(map[string]string{
		"APP_ENV":               "testing",
		"APP_KEY":               "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER":        "memory",
		"CACHE_STORE":           "memory",
		"SHORTENER_ADMIN_HOSTS": "dash.short.test",
		"SHORTENER_WORKERS":     "2",
	})

	pkg := shortener.New(func(cfg *shortener.Config) {
		cfg.MountGlobalHostGate = true
		cfg.Resolver = resolver
	})

	app, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{pkg},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Get("/admin/ping", func(r *web.Request) *web.Response {
					if shortener.QueueFrom(r.Context()) == nil || shortener.AggregatorFrom(r.Context()) == nil {
						return web.Text("missing services").WithStatus(http.StatusInternalServerError)
					}
					return web.Text("admin-pong")
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer func() {
		_ = pkg.Close(context.Background())
		_ = app.Close()
	}()

	// 1. Admin host reaches Laravel admin route
	reqAdmin := httptest.NewRequest(http.MethodGet, "https://dash.short.test/admin/ping", nil)
	recAdmin := httptest.NewRecorder()
	app.ServeHTTP(recAdmin, reqAdmin)
	if recAdmin.Code != http.StatusOK || recAdmin.Body.String() != "admin-pong" {
		t.Fatalf("admin route failed: %d %q", recAdmin.Code, recAdmin.Body.String())
	}

	// 2. Public shortlink host redirects /x/yt/go-launch?plan=free&ref=abc with target-wins + utm_source=x/yt
	reqPub := httptest.NewRequest(http.MethodGet, "https://s.test/x/yt/go-launch?plan=free&ref=abc", nil)
	reqPub.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/128.0.0.0 Safari/537.36")
	reqPub.Header.Set("CF-IPCountry", "GB")
	reqPub.Header.Set("Referer", "https://t.co/abc")
	recPub := httptest.NewRecorder()
	app.ServeHTTP(recPub, reqPub)

	if recPub.Code != http.StatusFound {
		t.Fatalf("redirect status = %d, want 302", recPub.Code)
	}
	if recPub.Header().Get("Content-Security-Policy") != shortener.DefaultPublicCSP {
		t.Fatalf("expected strict CSP on public shortlink redirect")
	}
	loc, _ := url.Parse(recPub.Header().Get("Location"))
	if loc.Query().Get("plan") != "pro" || loc.Query().Get("ref") != "abc" || loc.Query().Get("utm_source") != "x/yt" {
		t.Fatalf("unexpected redirect location: %s", loc.String())
	}

	// 3. Expired and unsafe targets return 404
	for _, path := range []string{"/old", "/bad", "/admin/ping"} {
		req := httptest.NewRequest(http.MethodGet, "https://s.test"+path, nil)
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("public host %s status = %d, want 404", path, rec.Code)
		}
	}

	// 4. Flush visit queue and verify hourly rollup recorded the redirect
	if err := pkg.Queue().Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	st := pkg.Aggregator().Stats("lnk_go", time.Now().UTC().Add(time.Minute))
	if st.LastDay.Total != 1 || st.LastDay.Stats.Source[0].Name != "x/yt" || st.LastDay.Stats.Country[0].Name != "gb" {
		t.Fatalf("unexpected visit rollup after redirect: %+v", st.LastDay)
	}
}

func TestRateLimiterAndSlugGeneration(t *testing.T) {
	t.Parallel()

	rl := shortener.NewRateLimiter(true)
	defer rl.Close()

	for i := 1; i <= 3; i++ {
		ok, rem, _ := rl.Allow("ip:1", 3, time.Minute)
		if !ok || rem != 3-i {
			t.Fatalf("attempt %d: ok=%v rem=%d", i, ok, rem)
		}
	}
	if ok, rem, _ := rl.Allow("ip:1", 3, time.Minute); ok || rem != 0 {
		t.Fatalf("4th attempt must be blocked: ok=%v rem=%d", ok, rem)
	}

	slug := shortener.RandomSlug("", 8)
	if len(slug) != 8 || !shortener.IsValidSlug(slug, "") {
		t.Fatalf("unexpected generated slug: %q", slug)
	}
}

func TestDropWhenFullClientIPAndCountMaps(t *testing.T) {
	t.Parallel()

	block := make(chan struct{})
	started := make(chan struct{}, 1)
	q := shortener.NewVisitQueue(shortener.VisitSinkFunc(func(_ context.Context, _ shortener.ParsedVisit) error {
		select {
		case started <- struct{}{}:
		default:
		}
		<-block
		return nil
	}), shortener.VisitQueueConfig{
		Workers:      1,
		BufferSize:   1,
		DropWhenFull: true,
	})

	q.Enqueue(shortener.VisitEvent{LinkID: "1", UserAgent: "Mozilla/5.0 Chrome/128.0"})
	<-started
	q.Enqueue(shortener.VisitEvent{LinkID: "2", UserAgent: "Mozilla/5.0 Chrome/128.0"}) // fills buffer of 1
	dropped := !q.Enqueue(shortener.VisitEvent{LinkID: "3", UserAgent: "Mozilla/5.0 Chrome/128.0"})
	close(block)
	_ = q.Close(context.Background())

	if !dropped || q.Stats().Dropped != 1 || q.Stats().Processed != 2 {
		t.Fatalf("unexpected drop stats: dropped=%v stats=%+v", dropped, q.Stats())
	}

	req := httptest.NewRequest(http.MethodGet, "https://ktz.sh/abc", nil)
	req.RemoteAddr = "10.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.5, 10.0.0.1")
	if ip := shortener.ClientIP(req, false); ip != "10.0.0.1" {
		t.Fatalf("ClientIP untrusted = %q", ip)
	}
	if ip := shortener.ClientIP(req, true); ip != "203.0.113.5" {
		t.Fatalf("ClientIP trusted = %q", ip)
	}

	raw, err := shortener.MarshalCountMap(map[string]int{"x": 4, "yt": 2})
	if err != nil {
		t.Fatalf("MarshalCountMap: %v", err)
	}
	m, err := shortener.UnmarshalCountMap(raw)
	if err != nil || m["x"] != 4 || m["yt"] != 2 {
		t.Fatalf("UnmarshalCountMap = (%v, %v)", m, err)
	}
}
