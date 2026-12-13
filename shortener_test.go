package shortener_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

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
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer flushCancel()
	if err := pkg.Queue().Flush(flushCtx); err != nil {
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
	var unblockOnce sync.Once
	unblock := func() { unblockOnce.Do(func() { close(block) }) }
	t.Cleanup(unblock)

	started := make(chan struct{}, 1)
	q := shortener.NewVisitQueue(shortener.VisitSinkFunc(func(ctx context.Context, _ shortener.ParsedVisit) error {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-block:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}), shortener.VisitQueueConfig{
		Workers:      1,
		BufferSize:   1,
		DropWhenFull: true,
	})

	q.Enqueue(shortener.VisitEvent{LinkID: "1", UserAgent: "Mozilla/5.0 Chrome/128.0"})
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for worker to start first visit")
	}
	q.Enqueue(shortener.VisitEvent{LinkID: "2", UserAgent: "Mozilla/5.0 Chrome/128.0"}) // fills buffer of 1
	dropped := !q.Enqueue(shortener.VisitEvent{LinkID: "3", UserAgent: "Mozilla/5.0 Chrome/128.0"})
	unblock()

	closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer closeCancel()
	if err := q.Close(closeCtx); err != nil {
		t.Fatalf("Close: %v", err)
	}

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

func TestVisitQueueConcurrentFlushAndEnqueueSnapshot(t *testing.T) {
	t.Parallel()

	var processed atomic.Int64
	q := shortener.NewVisitQueue(shortener.VisitSinkFunc(func(_ context.Context, _ shortener.ParsedVisit) error {
		processed.Add(1)
		return nil
	}), shortener.VisitQueueConfig{
		Workers:    4,
		BufferSize: 32,
	})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = q.Close(ctx)
	}()

	// Repeated concurrent Enqueue + Flush across idle/active transitions must not race or panic.
	var wg sync.WaitGroup
	for p := 0; p < 4; p++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 60; i++ {
				q.Enqueue(shortener.VisitEvent{
					LinkID:    fmt.Sprintf("lnk_%d", id),
					UserAgent: "Mozilla/5.0 Chrome/128.0",
				})
				if i%10 == 0 {
					time.Sleep(time.Millisecond)
				}
			}
		}(p)
	}
	for f := 0; f < 4; f++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				if err := q.Flush(ctx); err != nil {
					t.Errorf("Flush failed: %v", err)
				}
				cancel()
			}
		}()
	}
	wg.Wait()

	// Snapshot semantics: a blocked visit submitted AFTER Flush starts must not block that Flush.
	blockGen2 := make(chan struct{})
	var releaseGen2 sync.Once
	unblockGen2 := func() { releaseGen2.Do(func() { close(blockGen2) }) }
	t.Cleanup(unblockGen2)

	blockGen1 := make(chan struct{})
	var releaseGen1 sync.Once
	unblockGen1 := func() { releaseGen1.Do(func() { close(blockGen1) }) }
	t.Cleanup(unblockGen1)

	gen1Started := make(chan struct{}, 1)
	q2 := shortener.NewVisitQueue(shortener.VisitSinkFunc(func(ctx context.Context, v shortener.ParsedVisit) error {
		if v.LinkID == "gen1" {
			select {
			case gen1Started <- struct{}{}:
			default:
			}
			select {
			case <-blockGen1:
			case <-ctx.Done():
				return ctx.Err()
			}
			return nil
		}
		select {
		case <-blockGen2:
		case <-ctx.Done():
			return ctx.Err()
		}
		return nil
	}), shortener.VisitQueueConfig{
		Workers:    2,
		BufferSize: 8,
	})
	defer func() {
		unblockGen1()
		unblockGen2()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = q2.Close(ctx)
	}()

	q2.Enqueue(shortener.VisitEvent{LinkID: "gen1", UserAgent: "Mozilla/5.0 Chrome/128.0"})
	select {
	case <-gen1Started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for gen1")
	}

	flushDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		flushDone <- q2.Flush(ctx)
	}()
	time.Sleep(15 * time.Millisecond)

	// Enqueue gen2 (blocked) after Flush has sealed gen1.
	q2.Enqueue(shortener.VisitEvent{LinkID: "gen2", UserAgent: "Mozilla/5.0 Chrome/128.0"})
	unblockGen1()

	select {
	case err := <-flushDone:
		if err != nil {
			t.Fatalf("Flush(gen1) failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Flush was delayed by visit enqueued after Flush began")
	}
}

func TestVisitQueueBoundedWorkerConcurrency(t *testing.T) {
	t.Parallel()

	const workers = 2
	var active atomic.Int32
	var peak atomic.Int32

	q := shortener.NewVisitQueue(shortener.VisitSinkFunc(func(_ context.Context, _ shortener.ParsedVisit) error {
		cur := active.Add(1)
		for {
			prev := peak.Load()
			if cur <= prev || peak.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
		active.Add(-1)
		return nil
	}), shortener.VisitQueueConfig{
		Workers:      workers,
		BufferSize:   2,
		DropWhenFull: false,
	})

	for i := 0; i < 30; i++ {
		if !q.Enqueue(shortener.VisitEvent{LinkID: "lnk", UserAgent: "Mozilla/5.0 Chrome/128.0"}) {
			t.Fatalf("event %d unexpectedly rejected", i)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := q.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := peak.Load(); got > workers {
		t.Fatalf("peak sink concurrency = %d, want <= %d", got, workers)
	}
	if got := q.Stats().Processed; got != 30 {
		t.Fatalf("processed = %d, want 30", got)
	}
}

func TestVisitQueueCanceledFlushAndCloseNoGoroutineLeak(t *testing.T) {
	// Not parallel so goroutine count stays deterministic.
	block := make(chan struct{})
	var unblockOnce sync.Once
	unblock := func() { unblockOnce.Do(func() { close(block) }) }
	t.Cleanup(unblock)

	started := make(chan struct{}, 1)
	q := shortener.NewVisitQueue(shortener.VisitSinkFunc(func(ctx context.Context, _ shortener.ParsedVisit) error {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-block:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}), shortener.VisitQueueConfig{
		Workers:    1,
		BufferSize: 4,
	})

	q.Enqueue(shortener.VisitEvent{LinkID: "1", UserAgent: "Mozilla/5.0 Chrome/128.0"})
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for worker")
	}

	runtime.GC()
	baseline := runtime.NumGoroutine()

	// 25 canceled Flush calls and 25 canceled Close calls must not leak waiter goroutines.
	for i := 0; i < 25; i++ {
		fCtx, fCancel := context.WithTimeout(context.Background(), time.Millisecond)
		if err := q.Flush(fCtx); !errors.Is(err, context.DeadlineExceeded) {
			fCancel()
			t.Fatalf("Flush #%d got %v, want DeadlineExceeded", i, err)
		}
		fCancel()
	}
	for i := 0; i < 25; i++ {
		cCtx, cCancel := context.WithTimeout(context.Background(), time.Millisecond)
		if err := q.Close(cCtx); !errors.Is(err, context.DeadlineExceeded) {
			cCancel()
			t.Fatalf("Close #%d got %v, want DeadlineExceeded", i, err)
		}
		cCancel()
	}

	runtime.GC()
	afterCanceled := runtime.NumGoroutine()
	if afterCanceled > baseline+4 {
		t.Fatalf("goroutines grew from %d to %d after repeated canceled Flush/Close", baseline, afterCanceled)
	}

	// Unblock sink -> final Close succeeds cleanly.
	unblock()
	finalCtx, finalCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer finalCancel()
	if err := q.Close(finalCtx); err != nil {
		t.Fatalf("final Close failed: %v", err)
	}
	if q.Stats().Processed != 1 {
		t.Fatalf("processed = %d, want 1", q.Stats().Processed)
	}
}

func TestVisitQueueCooperativeTimeoutForceCloseAndBlockedOnError(t *testing.T) {
	t.Parallel()

	t.Run("cooperative timeout", func(t *testing.T) {
		t.Parallel()
		q := shortener.NewVisitQueue(shortener.VisitSinkFunc(func(ctx context.Context, _ shortener.ParsedVisit) error {
			<-ctx.Done()
			return ctx.Err()
		}), shortener.VisitQueueConfig{
			Workers:        1,
			BufferSize:     4,
			ProcessTimeout: 30 * time.Millisecond,
		})
		q.Enqueue(shortener.VisitEvent{LinkID: "slow", UserAgent: "Mozilla/5.0 Chrome/128.0"})
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := q.Close(ctx); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if q.Stats().Errors != 1 {
			t.Fatalf("expected 1 timeout error, got %+v", q.Stats())
		}
	})

	t.Run("forced shutdown cancels in-flight sink", func(t *testing.T) {
		t.Parallel()
		started := make(chan struct{}, 1)
		q := shortener.NewVisitQueue(shortener.VisitSinkFunc(func(ctx context.Context, _ shortener.ParsedVisit) error {
			select {
			case started <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return ctx.Err()
		}), shortener.VisitQueueConfig{
			Workers:        1,
			BufferSize:     4,
			ProcessTimeout: 30 * time.Second,
		})
		q.Enqueue(shortener.VisitEvent{LinkID: "hang", UserAgent: "Mozilla/5.0 Chrome/128.0"})
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for sink start")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := q.ForceClose(ctx); err != nil {
			t.Fatalf("ForceClose: %v", err)
		}
		if q.Stats().Errors != 1 {
			t.Fatalf("expected 1 canceled error, got %+v", q.Stats())
		}
	})

	t.Run("blocked OnError does not stall workers", func(t *testing.T) {
		t.Parallel()
		errBlock := make(chan struct{})
		var releaseErr sync.Once
		unblockErr := func() { releaseErr.Do(func() { close(errBlock) }) }
		t.Cleanup(unblockErr)

		q := shortener.NewVisitQueue(shortener.VisitSinkFunc(func(_ context.Context, v shortener.ParsedVisit) error {
			if v.LinkID == "fail" {
				return errors.New("boom")
			}
			return nil
		}), shortener.VisitQueueConfig{
			Workers:    1,
			BufferSize: 8,
			OnError: func(_ shortener.ParsedVisit, _ error) {
				<-errBlock
			},
		})

		q.Enqueue(shortener.VisitEvent{LinkID: "fail", UserAgent: "Mozilla/5.0 Chrome/128.0"})
		q.Enqueue(shortener.VisitEvent{LinkID: "ok-1", UserAgent: "Mozilla/5.0 Chrome/128.0"})
		q.Enqueue(shortener.VisitEvent{LinkID: "ok-2", UserAgent: "Mozilla/5.0 Chrome/128.0"})

		flushCtx, flushCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer flushCancel()
		if err := q.Flush(flushCtx); err != nil {
			t.Fatalf("Flush blocked by OnError: %v", err)
		}
		if st := q.Stats(); st.Processed != 2 || st.Errors != 1 {
			t.Fatalf("unexpected stats while OnError blocked: %+v", st)
		}

		unblockErr()
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer closeCancel()
		if err := q.Close(closeCtx); err != nil {
			t.Fatalf("Close: %v", err)
		}
	})
}

func TestRandomSlugCheckedAndEdgeCases(t *testing.T) {
	t.Parallel()

	// Oversized alphabet (>256 unique symbols) must terminate and produce valid UTF-8.
	var bigRunes strings.Builder
	for r := rune(0x0100); r < rune(0x0100+300); r++ {
		bigRunes.WriteRune(r)
	}
	bigAlphabet := bigRunes.String()

	sBig, err := shortener.TryRandomSlug(bigAlphabet, 12)
	if err != nil {
		t.Fatalf("TryRandomSlug oversized alphabet: %v", err)
	}
	if !utf8.ValidString(sBig) || utf8.RuneCountInString(sBig) != 12 {
		t.Fatalf("oversized alphabet slug invalid: %q", sBig)
	}
	if sCompat := shortener.RandomSlug(bigAlphabet, 10); !utf8.ValidString(sCompat) || utf8.RuneCountInString(sCompat) != 10 {
		t.Fatalf("RandomSlug oversized alphabet invalid: %q", sCompat)
	}

	// Multibyte Unicode alphabet produces valid UTF-8 runes.
	uni := "αβγδ😀🚀"
	sUni, err := shortener.TryRandomSlug(uni, 8)
	if err != nil || !utf8.ValidString(sUni) || utf8.RuneCountInString(sUni) != 8 {
		t.Fatalf("Unicode slug = (%q, %v)", sUni, err)
	}

	// Duplicate symbols rejected by TryRandomSlug.
	if _, err := shortener.TryRandomSlug("abca", 6); !errors.Is(err, shortener.ErrDuplicateAlphabetSymbol) {
		t.Fatalf("duplicate alphabet err = %v, want ErrDuplicateAlphabetSymbol", err)
	}

	// Invalid lengths rejected by TryRandomSlug.
	for _, badLen := range []int{0, -5, shortener.DefaultMaxSlugLength + 1} {
		if _, err := shortener.TryRandomSlug("", badLen); !errors.Is(err, shortener.ErrInvalidSlugLength) {
			t.Fatalf("length %d err = %v, want ErrInvalidSlugLength", badLen, err)
		}
	}

	// Ordinary ASCII generation.
	sASCII, err := shortener.TryRandomSlug("", 16)
	if err != nil || len(sASCII) != 16 || !shortener.IsValidSlug(sASCII, "") {
		t.Fatalf("ordinary ASCII slug = (%q, %v)", sASCII, err)
	}
}

func TestRollupAggregatorRetentionPruneFutureAlignmentAndMonotonicUpdatedAt(t *testing.T) {
	t.Parallel()

	t.Run("PruneBefore and automatic retention", func(t *testing.T) {
		t.Parallel()
		agg := shortener.NewRollupAggregatorWithRetention(48 * time.Hour)
		t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
		t1 := t0.Add(24 * time.Hour)
		t2 := t0.Add(72 * time.Hour)

		_ = agg.RecordVisit(context.Background(), shortener.ParsedVisit{LinkID: "old-only", Timestamp: t0})
		_ = agg.RecordVisit(context.Background(), shortener.ParsedVisit{LinkID: "keep", Timestamp: t1})
		// Advancing to t2 triggers automatic pruning of buckets older than t2 - 48h (t1 is exact boundary, t0 pruned).
		_ = agg.RecordVisit(context.Background(), shortener.ParsedVisit{LinkID: "keep", Timestamp: t2})

		if got := agg.Buckets("old-only"); len(got) != 0 {
			t.Fatalf("expected old-only pruned, got %+v", got)
		}
		if got := agg.Buckets("keep"); len(got) != 2 {
			t.Fatalf("expected 2 kept buckets, got %d", len(got))
		}

		removed := agg.PruneBefore(t2)
		if removed != 1 {
			t.Fatalf("PruneBefore removed = %d, want 1", removed)
		}
		if got := agg.Buckets("keep"); len(got) != 1 || !got[0].Hour.Equal(t2) {
			t.Fatalf("after PruneBefore got %+v", got)
		}
	})

	t.Run("future buckets excluded and UTC-aligned periods invariant across HH:00/HH:30/HH:59", func(t *testing.T) {
		t.Parallel()
		day := time.Date(2026, 6, 15, 14, 0, 0, 0, time.UTC)
		buckets := []shortener.HourlyBucket{
			{LinkID: "l", Hour: day.Add(-24 * time.Hour), Total: 100}, // outside 24 UTC hours, inside 7d
			{LinkID: "l", Hour: day.Add(-23 * time.Hour), Total: 2},   // LastDay index 0
			{LinkID: "l", Hour: day, Total: 5},                        // LastDay index 23, LastWeek index 6
			{LinkID: "l", Hour: day.Add(time.Hour), Total: 999},       // future -> excluded from all periods
		}

		for _, minute := range []int{0, 30, 59} {
			now := time.Date(2026, 6, 15, 14, minute, 0, 0, time.UTC)
			st := shortener.AggregateBuckets(buckets, now)
			if st.LastDay.Total != 7 {
				t.Fatalf("minute=%d LastDay.Total = %d, want 7", minute, st.LastDay.Total)
			}
			if st.LastDay.Views[0] != 2 || st.LastDay.Views[23] != 5 {
				t.Fatalf("minute=%d LastDay.Views[0]=%d [23]=%d, want 2 and 5", minute, st.LastDay.Views[0], st.LastDay.Views[23])
			}
			if st.LastWeek.Total != 107 || st.LastWeek.Views[5] != 102 || st.LastWeek.Views[6] != 5 {
				t.Fatalf("minute=%d LastWeek total=%d views[5]=%d views[6]=%d", minute, st.LastWeek.Total, st.LastWeek.Views[5], st.LastWeek.Views[6])
			}
			if st.LastMonth.Total != 107 || st.LastYear.Total != 107 {
				t.Fatalf("minute=%d future bucket leaked into month=%d year=%d", minute, st.LastMonth.Total, st.LastYear.Total)
			}
		}
	})

	t.Run("out-of-order RecordVisit keeps UpdatedAt monotonic", func(t *testing.T) {
		t.Parallel()
		agg := shortener.NewRollupAggregator()
		later := time.Date(2026, 6, 15, 14, 45, 0, 0, time.UTC)
		earlier := time.Date(2026, 6, 15, 14, 10, 0, 0, time.UTC)

		if err := agg.RecordVisit(context.Background(), shortener.ParsedVisit{LinkID: "l", Timestamp: later}); err != nil {
			t.Fatal(err)
		}
		if err := agg.RecordVisit(context.Background(), shortener.ParsedVisit{LinkID: "l", Timestamp: earlier}); err != nil {
			t.Fatal(err)
		}
		buckets := agg.Buckets("l")
		if len(buckets) != 1 || buckets[0].Total != 2 || !buckets[0].UpdatedAt.Equal(later) {
			t.Fatalf("UpdatedAt regressed: %+v", buckets)
		}
	})

	t.Run("concurrent ingestion and export under race detector", func(t *testing.T) {
		t.Parallel()
		agg := shortener.NewRollupAggregator()
		base := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
		var wg sync.WaitGroup
		for w := 0; w < 4; w++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for i := 0; i < 50; i++ {
					_ = agg.RecordVisit(context.Background(), shortener.ParsedVisit{
						LinkID:    fmt.Sprintf("lnk-%d", id%2),
						Browser:   "chrome",
						Timestamp: base.Add(time.Duration(i) * time.Minute),
					})
				}
			}(w)
		}
		for r := 0; r < 3; r++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 20; i++ {
					_ = agg.Buckets("lnk-0")
					_ = agg.Stats("lnk-0", base.Add(time.Hour))
					if _, err := json.Marshal(agg); err != nil {
						t.Errorf("MarshalJSON: %v", err)
					}
				}
			}()
		}
		wg.Wait()
	})
}

func TestNilRateLimiterAllowSafe(t *testing.T) {
	t.Parallel()

	var rl *shortener.RateLimiter
	ok, rem, reset := rl.Allow("ip:1", 5, time.Minute)
	if !ok || rem != 5 || reset.IsZero() {
		t.Fatalf("nil RateLimiter.Allow = (%v, %d, %v), want (true, 5, non-zero)", ok, rem, reset)
	}
}

func TestBuildTargetQueryPreservationAndMalformedHandling(t *testing.T) {
	t.Parallel()

	// Exact query serialization, repeated keys, and escaping preserved when merging.
	raw := "https://example.com/p?z=1&tag=a&tag=b&q=hello%20world#sec"
	merged, err := shortener.BuildSafeTarget(raw, url.Values{"tag": {"override"}, "ref": {"abc"}}, "yt")
	if err != nil {
		t.Fatalf("BuildSafeTarget: %v", err)
	}
	wantPrefix := "https://example.com/p?z=1&tag=a&tag=b&q=hello%20world&"
	if !strings.HasPrefix(merged, wantPrefix) {
		t.Fatalf("existing query representation altered: got %q, want prefix %q", merged, wantPrefix)
	}
	if !strings.Contains(merged, "ref=abc") || !strings.Contains(merged, "utm_source=yt") || !strings.HasSuffix(merged, "#sec") {
		t.Fatalf("merged additions missing: %q", merged)
	}

	// Raw semicolons and invalid percent-escapes fail BuildSafeTarget and leave BuildTarget unchanged.
	for _, malformed := range []string{
		"https://example.com/p?a=1;b=2",
		"https://example.com/p?a=%ZZ",
	} {
		if _, err := shortener.BuildSafeTarget(malformed, url.Values{"ref": {"x"}}, "yt"); !errors.Is(err, shortener.ErrInvalidRedirectQuery) {
			t.Fatalf("BuildSafeTarget(%q) err = %v, want ErrInvalidRedirectQuery", malformed, err)
		}
		if got := shortener.BuildTarget(malformed, url.Values{"ref": {"x"}}, "yt"); got != malformed {
			t.Fatalf("BuildTarget(%q) = %q, want original unchanged", malformed, got)
		}
	}
}

func TestSlugLengthAndPrefixDepthConsistency(t *testing.T) {
	t.Parallel()

	for _, n := range []int{64, 65, 128} {
		slug := strings.Repeat("a", n)
		if !shortener.IsValidSlug(slug, "") {
			t.Fatalf("IsValidSlug rejected length %d", n)
		}
		if !shortener.ShortLinkPathRegex.MatchString("/" + slug) {
			t.Fatalf("ShortLinkPathRegex rejected length %d", n)
		}
		if rp, ok := shortener.ResolvePath("/" + slug); !ok || rp.Address != slug {
			t.Fatalf("ResolvePath rejected length %d: (%+v, %v)", n, rp, ok)
		}
	}

	tooLong := strings.Repeat("a", 129)
	if shortener.IsValidSlug(tooLong, "") || shortener.ShortLinkPathRegex.MatchString("/"+tooLong) {
		t.Fatal("length 129 must be rejected by IsValidSlug and ShortLinkPathRegex")
	}
	if _, ok := shortener.ResolvePath("/" + tooLong); ok {
		t.Fatal("length 129 must be rejected by ResolvePath")
	}

	// End-to-end Laravel package with MaxPrefixSegments = 6 and 65-char slug.
	slug65 := strings.Repeat("b", 65)
	env := config.NewEnv(map[string]string{
		"APP_ENV":               "testing",
		"APP_KEY":               "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER":        "memory",
		"CACHE_STORE":           "memory",
		"SHORTENER_ADMIN_HOSTS": "dash.test",
	})
	pkg := shortener.New(func(cfg *shortener.Config) {
		cfg.MountGlobalHostGate = true
		cfg.Resolve.MaxPrefixSegments = 6
		cfg.Resolver = shortener.LinkResolverFunc(func(_ context.Context, _, addr string) (*shortener.Link, error) {
			if addr == slug65 {
				return &shortener.Link{ID: "l65", Address: slug65, Target: "https://example.com/ok"}, nil
			}
			return nil, nil
		})
	})
	app, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{pkg},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = pkg.Close(ctx)
		_ = app.Close()
	}()

	req := httptest.NewRequest(http.MethodGet, "https://pub.test/a/b/c/d/e/f/"+slug65, nil)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("6-prefix 65-char slug status = %d, want 302", rec.Code)
	}
}

func TestIsValidSlugMixedStandardAndCustomAlphabet(t *testing.T) {
	t.Parallel()

	if !shortener.IsValidSlug("launch.2026_v1-a", ".") {
		t.Fatal("expected mixed standard + custom '.' slug to be valid")
	}
	if !shortener.IsValidSlug("standard_slug-1", ".") {
		t.Fatal("expected pure standard slug to be valid with customAlphabet")
	}
	if shortener.IsValidSlug("launch.2026!", ".") {
		t.Fatal("expected slug with char outside both standard and custom alphabets to be invalid")
	}
}

func TestRedirectStatusValidation(t *testing.T) {
	t.Parallel()

	resolver := shortener.LinkResolverFunc(func(_ context.Context, _, addr string) (*shortener.Link, error) {
		return &shortener.Link{ID: "1", Address: addr, Target: "https://example.com/ok"}, nil
	})

	cases := []struct {
		code  int
		valid bool
		want  int
	}{
		{0, true, http.StatusFound},
		{http.StatusMovedPermanently, true, http.StatusMovedPermanently},
		{http.StatusFound, true, http.StatusFound},
		{http.StatusSeeOther, true, http.StatusSeeOther},
		{http.StatusTemporaryRedirect, true, http.StatusTemporaryRedirect},
		{http.StatusPermanentRedirect, true, http.StatusPermanentRedirect},
		{http.StatusOK, false, http.StatusFound},
		{http.StatusNotFound, false, http.StatusFound},
		{-1, false, http.StatusFound},
		{9999, false, http.StatusFound},
	}

	for _, tc := range cases {
		h, err := shortener.TryRedirectHandler(resolver, nil, shortener.RedirectOptions{StatusCode: tc.code})
		if tc.valid && err != nil {
			t.Fatalf("TryRedirectHandler(%d) unexpected err: %v", tc.code, err)
		}
		if !tc.valid && !errors.Is(err, shortener.ErrInvalidRedirectStatus) {
			t.Fatalf("TryRedirectHandler(%d) err = %v, want ErrInvalidRedirectStatus", tc.code, err)
		}
		if tc.valid {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://s.test/go", nil))
			if rec.Code != tc.want {
				t.Fatalf("TryRedirectHandler(%d) status = %d, want %d", tc.code, rec.Code, tc.want)
			}
		}

		// Compatibility RedirectHandler normalizes invalid codes to 302 without panicking.
		compat := shortener.RedirectHandler(resolver, nil, shortener.RedirectOptions{StatusCode: tc.code})
		rec := httptest.NewRecorder()
		compat.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://s.test/go", nil))
		if rec.Code != tc.want {
			t.Fatalf("RedirectHandler(%d) status = %d, want %d", tc.code, rec.Code, tc.want)
		}
	}

	// Package.Register rejects invalid RedirectStatusCode before starting workers.
	env := config.NewEnv(map[string]string{
		"APP_ENV":        "testing",
		"APP_KEY":        "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER": "memory",
		"CACHE_STORE":    "memory",
	})
	badPkg := shortener.New(func(cfg *shortener.Config) {
		cfg.RedirectStatusCode = http.StatusOK
	})
	if _, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{badPkg},
	}); !errors.Is(err, shortener.ErrInvalidRedirectStatus) {
		t.Fatalf("Package.Register invalid status err = %v, want ErrInvalidRedirectStatus", err)
	}
	if badPkg.Queue() != nil {
		t.Fatal("expected no VisitQueue started when Package.Register fails validation")
	}
}

func TestLaravelPackageCustomSinkAggregatorBehavior(t *testing.T) {
	t.Parallel()

	newEnv := func() *config.Env {
		return config.NewEnv(map[string]string{
			"APP_ENV":        "testing",
			"APP_KEY":        "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			"SESSION_DRIVER": "memory",
			"CACHE_STORE":    "memory",
		})
	}

	t.Run("custom sink alone does not register disconnected aggregator", func(t *testing.T) {
		t.Parallel()
		var customCount atomic.Int32
		pkg := shortener.New(func(cfg *shortener.Config) {
			cfg.Sink = shortener.VisitSinkFunc(func(_ context.Context, _ shortener.ParsedVisit) error {
				customCount.Add(1)
				return nil
			})
		})
		env := newEnv()
		app, err := laravel.New(laravel.Options{
			Env:      env,
			Config:   config.FromEnv(env),
			Packages: []laravel.Package{pkg},
		})
		if err != nil {
			t.Fatalf("laravel.New: %v", err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = pkg.Close(ctx)
			_ = app.Close()
		}()

		if pkg.Aggregator() != nil || shortener.AggregatorFrom(app.Context(context.Background())) != nil {
			t.Fatal("expected nil Aggregator when custom Sink is set without EnableInMemoryRollup")
		}
		pkg.Queue().Enqueue(shortener.VisitEvent{LinkID: "l1", UserAgent: "Mozilla/5.0 Chrome/128.0"})
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := pkg.Queue().Flush(ctx); err != nil {
			t.Fatal(err)
		}
		if customCount.Load() != 1 {
			t.Fatalf("customCount = %d, want 1", customCount.Load())
		}
	})

	t.Run("custom sink with EnableInMemoryRollup records to both and joins errors", func(t *testing.T) {
		t.Parallel()
		var customErrs atomic.Int32
		pkg := shortener.New(func(cfg *shortener.Config) {
			cfg.EnableInMemoryRollup = true
			cfg.Sink = shortener.VisitSinkFunc(func(_ context.Context, _ shortener.ParsedVisit) error {
				return errors.New("db write failed")
			})
			cfg.OnVisitError = func(_ shortener.ParsedVisit, err error) {
				if err != nil {
					customErrs.Add(1)
				}
			}
		})
		env := newEnv()
		app, err := laravel.New(laravel.Options{
			Env:      env,
			Config:   config.FromEnv(env),
			Packages: []laravel.Package{pkg},
		})
		if err != nil {
			t.Fatalf("laravel.New: %v", err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = pkg.Close(ctx)
			_ = app.Close()
		}()

		if pkg.Aggregator() == nil || shortener.AggregatorFrom(app.Context(context.Background())) == nil {
			t.Fatal("expected non-nil Aggregator when EnableInMemoryRollup is true")
		}
		pkg.Queue().Enqueue(shortener.VisitEvent{LinkID: "l2", UserAgent: "Mozilla/5.0 Chrome/128.0"})
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := pkg.Close(ctx); err != nil {
			t.Fatal(err)
		}
		if got := len(pkg.Aggregator().Buckets("l2")); got != 1 {
			t.Fatalf("expected aggregator to still record visit on partial sink failure, buckets=%d", got)
		}
		if customErrs.Load() != 1 || pkg.Queue().Stats().Errors != 1 {
			t.Fatalf("expected joined error reported once, customErrs=%d stats=%+v", customErrs.Load(), pkg.Queue().Stats())
		}
	})
}

func TestParseCountryStrictTwoLetterASCII(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   string
		want string
	}{
		{"de", "DE"},
		{" US ", "US"},
		{"XX", "Unknown"},
		{"T1", "Unknown"},
		{"USA", "Unknown"},
		{"12", "Unknown"},
		{"U!", "Unknown"},
		{"éa", "Unknown"},
		{"🇩🇪", "Unknown"},
		{"", "Unknown"},
	}
	for _, tc := range cases {
		if got := shortener.ParseCountry(tc.in); got != tc.want {
			t.Errorf("ParseCountry(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestUnmarshalCountMapNullAndEdgeCases(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"", "   ", "null", "{}", `{"chrome":3}`} {
		m, err := shortener.UnmarshalCountMap([]byte(raw))
		if err != nil {
			t.Fatalf("UnmarshalCountMap(%q) unexpected err: %v", raw, err)
		}
		if m == nil {
			t.Fatalf("UnmarshalCountMap(%q) returned nil map", raw)
		}
		// Must be writable without panicking.
		m["test"]++
	}
	if _, err := shortener.UnmarshalCountMap([]byte(`{invalid`)); err == nil {
		t.Fatal("expected error for malformed JSON")
	}
}

func TestAddProtocolCustomSchemes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   string
		want string
	}{
		{"example.com", "https://example.com"},
		{"example.com/path", "https://example.com/path"},
		{"https://example.com", "https://example.com"},
		{"//cdn.example.com/a", "//cdn.example.com/a"},
		{"my-app://open/123", "my-app://open/123"},
		{"custom+v2://launch", "custom+v2://launch"},
		{"com.example.app://home", "com.example.app://home"},
		{"mailto:hi@example.com", "mailto:hi@example.com"},
	}
	for _, tc := range cases {
		if got := shortener.AddProtocol(tc.in); got != tc.want {
			t.Errorf("AddProtocol(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
