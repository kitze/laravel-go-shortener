package shortener

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"go.laravel.com/web"
)

// ErrInvalidRedirectStatus is returned when a non-redirect HTTP status code is configured.
var ErrInvalidRedirectStatus = errors.New("shortener: redirect status code must be 301, 302, 303, 307, or 308")

// IsValidRedirectStatus reports whether code is a supported HTTP redirect status
// (301, 302, 303, 307, or 308).
func IsValidRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

// DefaultPublicCSP is the strict Content-Security-Policy enforced on public
// short-domain responses so public redirect hosts never execute scripts or render frames.
const DefaultPublicCSP = "default-src 'none'; frame-ancestors 'none'"

type publicHostContextKey struct{}

// IsPublicHost reports whether the request was classified by HostGateMiddleware
// as targeting a non-admin public shortlink host.
func IsPublicHost(ctx context.Context) bool {
	v, _ := ctx.Value(publicHostContextKey{}).(bool)
	return v
}

// ParseAdminHosts parses a comma- or whitespace-separated ADMIN_HOSTS value
// into normalized lowercase hostnames (without port).
func ParseAdminHosts(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	seen := make(map[string]struct{}, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		h := HostWithoutPort(f)
		if h == "" {
			continue
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	return out
}

// IsAdminHost reports whether hostHeader matches any host in adminHosts.
// When adminHosts is empty, all hosts are treated as admin hosts (single-host mode).
func IsAdminHost(hostHeader string, adminHosts []string) bool {
	if len(adminHosts) == 0 {
		return true
	}
	h := HostWithoutPort(hostHeader)
	for _, ah := range adminHosts {
		if h == HostWithoutPort(ah) {
			return true
		}
	}
	return false
}

// SetSecurityHeaders applies baseline hardening headers to shortlink responses.
func SetSecurityHeaders(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-DNS-Prefetch-Control", "off")
	h.Set("X-Download-Options", "noopen")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("X-Permitted-Cross-Domain-Policies", "none")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

// HostGateConfig configures the ADMIN_HOSTS strict host & CSP gate middleware.
type HostGateConfig struct {
	// AdminHosts lists hostnames permitted to access admin/dashboard/API routes.
	// Any request whose Host is not in AdminHosts is treated as a public shortlink host.
	// If empty and StrictEmpty is false, every host is treated as an admin host.
	AdminHosts []string
	// StrictEmpty treats an empty AdminHosts list as public-only instead of admin-all.
	StrictEmpty bool
	// PublicCSP overrides DefaultPublicCSP on public shortlink host responses.
	PublicCSP string
	// DisableSecurityHeaders skips SetSecurityHeaders when true.
	DisableSecurityHeaders bool
	// AllowedPathPattern restricts which paths are accepted on public hosts (default: ShortLinkPathRegex).
	AllowedPathPattern *regexp.Regexp
	// PublicHandler handles allowed GET/HEAD shortlink paths on public hosts.
	// When nil, the request is forwarded to next with IsPublicHost(ctx) == true.
	PublicHandler http.Handler
	// NotFoundHandler renders 404 responses for blocked methods/paths on public hosts.
	NotFoundHandler http.Handler
}

// HostGateMiddleware enforces ADMIN_HOSTS isolation and strict CSP headers on
// public shortlink domains: non-admin hosts may only perform GET/HEAD against
// paths matching AllowedPathPattern (default ShortLinkPathRegex) and always
// receive Content-Security-Policy: default-src 'none'; frame-ancestors 'none'.
func HostGateMiddleware(cfg HostGateConfig) func(http.Handler) http.Handler {
	csp := strings.TrimSpace(cfg.PublicCSP)
	if csp == "" {
		csp = DefaultPublicCSP
	}
	pattern := cfg.AllowedPathPattern
	if pattern == nil {
		pattern = ShortLinkPathRegex
	}
	notFound := cfg.NotFoundHandler
	if notFound == nil {
		notFound = http.HandlerFunc(writePlainNotFound)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !cfg.DisableSecurityHeaders {
				SetSecurityHeaders(w.Header())
			}

			isAdmin := false
			if len(cfg.AdminHosts) == 0 {
				isAdmin = !cfg.StrictEmpty
			} else {
				isAdmin = IsAdminHost(r.Host, cfg.AdminHosts)
			}
			if isAdmin {
				next.ServeHTTP(w, r)
				return
			}

			// Public shortlink host: lock down CSP, methods, and path syntax.
			w.Header().Set("Content-Security-Policy", csp)
			w.Header().Set("X-Frame-Options", "DENY")

			isRead := r.Method == http.MethodGet || r.Method == http.MethodHead
			if !isRead || !pattern.MatchString(r.URL.Path) {
				notFound.ServeHTTP(w, r)
				return
			}

			pubReq := r.WithContext(context.WithValue(r.Context(), publicHostContextKey{}, true))
			if cfg.PublicHandler != nil {
				cfg.PublicHandler.ServeHTTP(w, pubReq)
				return
			}
			next.ServeHTTP(w, pubReq)
		})
	}
}

// LaravelHostGate adapts HostGateMiddleware into a go.laravel.com web.Middleware.
func LaravelHostGate(cfg HostGateConfig) web.Middleware {
	return web.WrapMiddleware(HostGateMiddleware(cfg))
}

func writePlainNotFound(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "Not found")
	}
}

// Link represents the minimal shortlink record needed by RedirectHandler.
type Link struct {
	ID        string
	UserID    string
	Address   string
	Target    string
	Domain    string
	Banned    bool
	ExpiresAt *time.Time
}

// LinkResolver looks up a shortlink by normalized host and slug address.
type LinkResolver interface {
	ResolveLink(ctx context.Context, host, address string) (*Link, error)
}

// LinkResolverFunc adapts a function into a LinkResolver.
type LinkResolverFunc func(ctx context.Context, host, address string) (*Link, error)

func (f LinkResolverFunc) ResolveLink(ctx context.Context, host, address string) (*Link, error) {
	return f(ctx, host, address)
}

// RedirectOptions configures RedirectHandler behavior.
type RedirectOptions struct {
	// StatusCode is the HTTP redirect status (default: http.StatusFound 302).
	StatusCode int
	// TrustProxy enables X-Forwarded-For / X-Real-IP extraction for analytics.
	TrustProxy bool
	// ResolveOptions customizes path resolution.
	Resolve ResolveOptions
	// Validation customizes safe redirect URL checks.
	Validation ValidationOptions
	// NotFoundHandler handles missing, expired, or banned links.
	NotFoundHandler http.Handler
	// ErrorHandler handles resolver errors (default: 500 plain text).
	ErrorHandler func(w http.ResponseWriter, r *http.Request, err error)
	// Now overrides the clock for expiry checks.
	Now func() time.Time
}

// TryRedirectHandler validates opts.StatusCode and returns a redirect
// [http.Handler], or [ErrInvalidRedirectStatus] if a non-zero non-redirect
// status code is configured.
func TryRedirectHandler(resolver LinkResolver, queue *VisitQueue, opts RedirectOptions) (http.Handler, error) {
	statusCode := opts.StatusCode
	if statusCode == 0 {
		statusCode = http.StatusFound
	} else if !IsValidRedirectStatus(statusCode) {
		return nil, fmt.Errorf("%w: %d", ErrInvalidRedirectStatus, statusCode)
	}
	opts.StatusCode = statusCode
	return buildRedirectHandler(resolver, queue, opts), nil
}

// RedirectHandler returns an http.Handler that resolves multi-segment channel
// prefix shortlinks (/x/yt/slug), validates the target URL, merges incoming
// query parameters (target wins) + utm_source, enqueues an async visit, and
// issues an HTTP redirect. Invalid or zero StatusCode values default to
// [http.StatusFound] (302); use [TryRedirectHandler] to reject invalid codes.
func RedirectHandler(resolver LinkResolver, queue *VisitQueue, opts RedirectOptions) http.Handler {
	if !IsValidRedirectStatus(opts.StatusCode) {
		opts.StatusCode = http.StatusFound
	}
	return buildRedirectHandler(resolver, queue, opts)
}

func buildRedirectHandler(resolver LinkResolver, queue *VisitQueue, opts RedirectOptions) http.Handler {
	statusCode := opts.StatusCode
	notFound := opts.NotFoundHandler
	if notFound == nil {
		notFound = http.HandlerFunc(writePlainNotFound)
	}
	errHandler := opts.ErrorHandler
	if errHandler == nil {
		errHandler = func(w http.ResponseWriter, r *http.Request, _ error) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusInternalServerError)
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, "Error")
			}
		}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			notFound.ServeHTTP(w, r)
			return
		}
		rp, ok := ResolvePath(r.URL.Path, opts.Resolve)
		if !ok || resolver == nil {
			notFound.ServeHTTP(w, r)
			return
		}

		host := RemoveWWW(HostWithoutPort(r.Host))
		link, err := resolver.ResolveLink(r.Context(), host, rp.Address)
		if err != nil {
			errHandler(w, r, err)
			return
		}
		now := nowFn()
		if link == nil || link.Banned || (link.ExpiresAt != nil && !link.ExpiresAt.After(now)) {
			notFound.ServeHTTP(w, r)
			return
		}

		target, err := BuildSafeTarget(link.Target, r.URL.Query(), rp.Source, opts.Validation)
		if err != nil {
			notFound.ServeHTTP(w, r)
			return
		}

		if queue != nil {
			src := rp.Source
			if src == "" {
				src = "direct"
			}
			queue.Enqueue(VisitEvent{
				LinkID:    link.ID,
				UserID:    link.UserID,
				UserAgent: r.Header.Get("User-Agent"),
				IP:        ClientIP(r, opts.TrustProxy),
				Country:   r.Header.Get("CF-IPCountry"),
				Referrer:  r.Header.Get("Referer"),
				Source:    src,
				Timestamp: now,
			})
		}

		http.Redirect(w, r, target, statusCode)
	})
}
