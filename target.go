// Package shortener provides a reusable shortlink redirect and analytics kit
// for Go and Laravel for Go applications: multi-segment channel prefix path
// resolution (/x/yt/slug), target-wins query parameter merging, safe redirect
// validation, ADMIN_HOSTS strict host & CSP gate middleware, async buffered
// visit worker queues with graceful drain, UA/browser/OS/device & referrer
// parsing, and hourly JSON rollup aggregation.
package shortener

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// DefaultLinkAlphabet omits visually ambiguous characters (0, 1, O, I, l, j).
	DefaultLinkAlphabet = "abcdefghkmnpqrstuvwxyzABCDEFGHKLMNPQRSTUVWXYZ23456789"
	// DefaultMaxSlugLength caps valid and generated shortlink slugs.
	DefaultMaxSlugLength = 128
	// DefaultMaxPrefixSegments caps the number of channel prefix segments (e.g. /a/b/c/d/slug).
	DefaultMaxPrefixSegments = 4
	// DefaultMaxSourceLength caps the joined utm_source prefix length.
	DefaultMaxSourceLength = 64
)

// DefaultLinkSources lists common channel prefixes used for attributed short links.
var DefaultLinkSources = []string{"x", "yt", "ig", "n", "li", "tt", "rd", "gh", "blog", "dc"}

// DefaultPreservedURLs are reserved single-segment paths that must not resolve as short slugs.
var DefaultPreservedURLs = []string{
	"login", "logout", "create-admin", "404", "settings", "admin", "stats",
	"signup", "banned", "report", "reset-password", "resetpassword",
	"verify-email", "verifyemail", "verify", "terms",
	"confirm-link-delete", "confirm-link-ban", "confirm-user-delete",
	"confirm-user-ban", "create-user", "confirm-domain-delete-admin",
	"confirm-domain-ban", "add-domain-form", "confirm-domain-delete",
	"get-report-email", "get-support-email", "link",
	"url-password", "url-info", "api", "static", "images", "privacy",
	"protected", "css", "fonts", "libs", "pricing",
}

var preservedURLSet = func() map[string]bool {
	m := make(map[string]bool, len(DefaultPreservedURLs))
	for _, p := range DefaultPreservedURLs {
		m[strings.ToLower(p)] = true
	}
	return m
}()

// ShortLinkPathPattern builds a path regexp matching up to maxPrefixSegments
// channel prefix segments followed by a slug up to [DefaultMaxSlugLength]
// characters (with optional trailing "+" info suffix).
func ShortLinkPathPattern(maxPrefixSegments int) *regexp.Regexp {
	if maxPrefixSegments <= 0 {
		maxPrefixSegments = DefaultMaxPrefixSegments
	}
	return regexp.MustCompile(fmt.Sprintf(
		`^/(?:[A-Za-z0-9_-]{1,64}/){0,%d}[A-Za-z0-9_-]{1,%d}\+?/?$`,
		maxPrefixSegments, DefaultMaxSlugLength,
	))
}

// ShortLinkPathRegex matches safe public shortlink paths: up to 4 channel
// prefix segments followed by a slug up to [DefaultMaxSlugLength] characters
// (with optional trailing "+" info suffix).
var ShortLinkPathRegex = ShortLinkPathPattern(DefaultMaxPrefixSegments)

// CatchAllShortLinkRegex matches any non-empty path composed of one or more segments.
var CatchAllShortLinkRegex = regexp.MustCompile(`^/(?:[^/]+/)*[^/]+/?$`)

var (
	customSchemeRegex = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*:|//)`)
)

// Validation errors returned by ValidateRedirectURL / BuildSafeTarget / TryRandomSlug.
var (
	ErrInvalidRedirectURL      = errors.New("shortener: invalid redirect URL")
	ErrDisallowedScheme        = errors.New("shortener: disallowed redirect URL scheme")
	ErrPrivateRedirectTarget   = errors.New("shortener: private or loopback redirect target is disallowed")
	ErrUnsafeRedirectHeader    = errors.New("shortener: redirect URL contains unsafe control characters")
	ErrInvalidRedirectQuery    = errors.New("shortener: invalid destination query string")
	ErrInvalidSlugLength       = errors.New("shortener: invalid slug length")
	ErrInvalidSlugAlphabet     = errors.New("shortener: invalid slug alphabet")
	ErrDuplicateAlphabetSymbol = errors.New("shortener: slug alphabet contains duplicate symbols")
)

// IsPreservedURL reports whether s is in DefaultPreservedURLs (case-insensitive).
func IsPreservedURL(s string) bool {
	return preservedURLSet[strings.ToLower(strings.TrimSpace(s))]
}

// IsValidSlug reports whether slug contains only safe URL slug characters
// (ASCII alphanumerics, '-', '_', or characters from customAlphabet) and fits
// within [DefaultMaxSlugLength].
func IsValidSlug(slug, customAlphabet string) bool {
	if slug == "" || len(slug) > DefaultMaxSlugLength || !utf8.ValidString(slug) {
		return false
	}
	for _, r := range slug {
		standard := (r >= 'a' && r <= 'z') ||
			(r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') ||
			r == '_' || r == '-'
		if standard {
			continue
		}
		if customAlphabet != "" && strings.ContainsRune(customAlphabet, r) {
			continue
		}
		return false
	}
	return true
}

// TryRandomSlug validates alphabet and length and generates a cryptographically
// uniform random slug. Supports arbitrary alphabet sizes and Unicode runes.
func TryRandomSlug(alphabet string, length int) (string, error) {
	if alphabet == "" {
		alphabet = DefaultLinkAlphabet
	}
	if length <= 0 || length > DefaultMaxSlugLength {
		return "", fmt.Errorf("%w: must be between 1 and %d", ErrInvalidSlugLength, DefaultMaxSlugLength)
	}
	if !utf8.ValidString(alphabet) {
		return "", ErrInvalidSlugAlphabet
	}
	runes := []rune(alphabet)
	if len(runes) == 0 {
		return "", ErrInvalidSlugAlphabet
	}
	seen := make(map[rune]struct{}, len(runes))
	for _, r := range runes {
		if _, dup := seen[r]; dup {
			return "", ErrDuplicateAlphabetSymbol
		}
		seen[r] = struct{}{}
	}
	return sampleRunes(runes, length)
}

func sampleRunes(runes []rune, length int) (string, error) {
	maxIdx := big.NewInt(int64(len(runes)))
	var b strings.Builder
	b.Grow(length)
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, maxIdx)
		if err != nil {
			return "", fmt.Errorf("shortener: generate random slug: %w", err)
		}
		b.WriteRune(runes[n.Int64()])
	}
	return b.String(), nil
}

// RandomSlug generates a cryptographically uniform random slug using alphabet.
// It supports arbitrary alphabet sizes and Unicode runes without looping or
// splitting multibyte characters. Use [TryRandomSlug] for strict validation.
func RandomSlug(alphabet string, length int) string {
	if alphabet == "" || !utf8.ValidString(alphabet) {
		alphabet = DefaultLinkAlphabet
	}
	if length <= 0 {
		length = 6
	}
	if length > DefaultMaxSlugLength {
		length = DefaultMaxSlugLength
	}
	runes := []rune(alphabet)
	if len(runes) == 0 {
		runes = []rune(DefaultLinkAlphabet)
	}
	slug, err := sampleRunes(runes, length)
	if err != nil {
		panic(err)
	}
	return slug
}

// ResolvedPath holds the parsed slug, multi-segment channel prefix source, and
// optional trailing "+" info marker from a shortlink URL path.
type ResolvedPath struct {
	// Address is the shortlink slug (last path segment with trailing "+" stripped).
	Address string
	// Source is the lowercased multi-segment channel prefix (e.g. "x/yt" for "/x/yt/slug"),
	// or empty when no prefix segments were present.
	Source string
	// Prefixes holds the individual lowercased prefix segments (e.g. ["x", "yt"]).
	Prefixes []string
	// HasPlus is true when the last path segment ended with "+".
	HasPlus bool
}

// ResolveOptions customizes ResolvePath behavior.
type ResolveOptions struct {
	// MaxPrefixSegments caps prefix depth (default: 4; <= 0 uses default).
	MaxPrefixSegments int
	// MaxSourceLength caps joined Source length (default: 64; <= 0 uses default).
	MaxSourceLength int
	// IgnorePreserved allows single-segment paths in DefaultPreservedURLs when true.
	IgnorePreserved bool
	// ExtraPreserved adds extra reserved single-segment names.
	ExtraPreserved map[string]bool
}

// ResolvePath extracts the multi-segment channel prefix and slug from rawPath
// (for example "/x/yt/my-launch" -> Source="x/yt", Address="my-launch").
func ResolvePath(rawPath string, opts ...ResolveOptions) (ResolvedPath, bool) {
	var cfg ResolveOptions
	if len(opts) > 0 {
		cfg = opts[0]
	}
	if cfg.MaxPrefixSegments <= 0 {
		cfg.MaxPrefixSegments = DefaultMaxPrefixSegments
	}
	if cfg.MaxSourceLength <= 0 {
		cfg.MaxSourceLength = DefaultMaxSourceLength
	}

	rawParts := strings.Split(rawPath, "/")
	segments := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		if p != "" {
			segments = append(segments, p)
		}
	}
	if len(segments) == 0 {
		return ResolvedPath{}, false
	}
	if len(segments)-1 > cfg.MaxPrefixSegments {
		return ResolvedPath{}, false
	}

	lastSeg := segments[len(segments)-1]
	hasPlus := strings.HasSuffix(lastSeg, "+")
	address := strings.TrimSuffix(lastSeg, "+")
	if address == "" || len(address) > DefaultMaxSlugLength {
		return ResolvedPath{}, false
	}

	if len(segments) == 1 && !cfg.IgnorePreserved {
		lower := strings.ToLower(address)
		if IsPreservedURL(lower) || (cfg.ExtraPreserved != nil && cfg.ExtraPreserved[lower]) {
			return ResolvedPath{}, false
		}
	}

	var prefixes []string
	source := ""
	if len(segments) > 1 {
		prefixes = make([]string, len(segments)-1)
		for i, seg := range segments[:len(segments)-1] {
			prefixes[i] = strings.ToLower(seg)
		}
		joined := strings.Join(prefixes, "/")
		if len(joined) > cfg.MaxSourceLength {
			joined = joined[:cfg.MaxSourceLength]
		}
		source = joined
	}

	return ResolvedPath{
		Address:  address,
		Source:   source,
		Prefixes: prefixes,
		HasPlus:  hasPlus,
	}, true
}

// BuildTarget merges incoming query parameters and an optional channel source
// prefix into linkTarget. Existing query parameters on linkTarget ALWAYS win
// and their original raw representation is preserved; only missing parameters
// are appended. If linkTarget or its existing query string cannot be parsed,
// linkTarget is returned unchanged.
func BuildTarget(linkTarget string, incomingQuery url.Values, source string) string {
	target, err := buildTarget(linkTarget, incomingQuery, source)
	if err != nil {
		return linkTarget
	}
	return target
}

func buildTarget(linkTarget string, incomingQuery url.Values, source string) (string, error) {
	u, err := url.Parse(linkTarget)
	if err != nil || u.Scheme == "" {
		return "", ErrInvalidRedirectURL
	}
	existing, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRedirectQuery, err)
	}
	additions := url.Values{}
	for key, vals := range incomingQuery {
		if len(vals) == 0 || existing.Has(key) {
			continue
		}
		additions.Set(key, vals[len(vals)-1])
	}
	if s := strings.TrimSpace(source); s != "" && !existing.Has("utm_source") && !additions.Has("utm_source") {
		additions.Set("utm_source", s)
	}
	if len(additions) > 0 {
		encoded := additions.Encode()
		if u.RawQuery == "" {
			u.RawQuery = encoded
		} else {
			u.RawQuery = u.RawQuery + "&" + encoded
		}
	}
	return u.String(), nil
}

// ValidationOptions controls redirect target validation rules.
type ValidationOptions struct {
	// AllowPrivateIPs allows private/loopback IP literals when true (default: false).
	AllowPrivateIPs bool
	// AllowCustomSchemes permits safe non-web schemes such as mailto: or slack:// (never javascript:/data:/vbscript:).
	AllowCustomSchemes bool
	// AllowedSchemes overrides the allowed scheme set when non-empty (e.g. ["https", "http"]).
	AllowedSchemes []string
}

var dangerousSchemes = map[string]bool{
	"javascript": true,
	"data":       true,
	"vbscript":   true,
	"file":       true,
	"blob":       true,
}

// ValidateRedirectURL checks that raw is a safe redirect target without CR/LF
// injection, dangerous schemes (javascript:/data:/vbscript:), protocol-relative
// open redirects, or private/loopback IP literals (unless AllowPrivateIPs is set).
func ValidateRedirectURL(raw string, opts ...ValidationOptions) error {
	var cfg ValidationOptions
	if len(opts) > 0 {
		cfg = opts[0]
	}
	if strings.TrimSpace(raw) == "" {
		return ErrInvalidRedirectURL
	}
	if strings.ContainsAny(raw, "\r\n\x00") || strings.ContainsAny(raw, " \t") {
		return ErrUnsafeRedirectHeader
	}
	if strings.HasPrefix(raw, "//") {
		return ErrDisallowedScheme
	}

	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return ErrInvalidRedirectURL
	}
	scheme := strings.ToLower(u.Scheme)
	if dangerousSchemes[scheme] {
		return fmt.Errorf("%w: %s", ErrDisallowedScheme, scheme)
	}

	if len(cfg.AllowedSchemes) > 0 {
		ok := false
		for _, s := range cfg.AllowedSchemes {
			if strings.EqualFold(s, scheme) {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("%w: %s", ErrDisallowedScheme, scheme)
		}
	} else if scheme != "http" && scheme != "https" {
		if !cfg.AllowCustomSchemes || !customSchemeRegex.MatchString(raw) {
			return fmt.Errorf("%w: %s", ErrDisallowedScheme, scheme)
		}
		return nil
	}

	if u.Host == "" {
		return ErrInvalidRedirectURL
	}
	host := u.Hostname()
	if host == "" {
		return ErrInvalidRedirectURL
	}
	if port := u.Port(); port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return ErrInvalidRedirectURL
		}
	}

	if ip := net.ParseIP(host); ip != nil {
		if !cfg.AllowPrivateIPs && isNonPublicIP(ip) {
			return ErrPrivateRedirectTarget
		}
		return nil
	}

	lowerHost := strings.ToLower(host)
	if !cfg.AllowPrivateIPs && (lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost")) {
		return ErrPrivateRedirectTarget
	}
	if !isValidPublicHostname(host, cfg.AllowPrivateIPs) {
		return ErrInvalidRedirectURL
	}
	return nil
}

// BuildSafeTarget validates linkTarget with ValidateRedirectURL before merging
// incomingQuery and source. Returns an error if the destination URL or its
// query string is invalid.
func BuildSafeTarget(linkTarget string, incomingQuery url.Values, source string, opts ...ValidationOptions) (string, error) {
	if err := ValidateRedirectURL(linkTarget, opts...); err != nil {
		return "", err
	}
	target, err := buildTarget(linkTarget, incomingQuery, source)
	if err != nil {
		return "", err
	}
	if err := ValidateRedirectURL(target, opts...); err != nil {
		return "", err
	}
	return target, nil
}

// IsValidWebURL validates an HTTP/HTTPS/FTP web URL while rejecting private/loopback IPs.
func IsValidWebURL(raw string) bool {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return false
	}
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "ftp://") && !strings.HasPrefix(lower, "//") {
		return false
	}
	parseTarget := raw
	if strings.HasPrefix(parseTarget, "//") {
		parseTarget = "http:" + parseTarget
	}
	u, err := url.Parse(parseTarget)
	if err != nil || u.Host == "" {
		return false
	}
	host := u.Hostname()
	if host == "" {
		return false
	}
	if port := u.Port(); port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return false
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		return !isNonPublicIP(ip)
	}
	return isValidPublicHostname(host, false)
}

// IsValidTargetURL allows valid web URLs or safe non-web custom schemes (mailto:, slack://, etc.).
func IsValidTargetURL(raw string) bool {
	if IsValidWebURL(raw) {
		return true
	}
	if strings.ContainsAny(raw, " \t\r\n\x00") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "http" || scheme == "https" || scheme == "ftp" || dangerousSchemes[scheme] {
		return false
	}
	return customSchemeRegex.MatchString(raw)
}

func isNonPublicIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		a, b, d := ip4[0], ip4[1], ip4[3]
		if a == 0 || a == 10 || a == 127 || a >= 224 {
			return true
		}
		if a == 100 && b >= 64 && b <= 127 {
			// RFC 6598 Carrier-Grade NAT (100.64.0.0/10)
			return true
		}
		if a == 169 && b == 254 {
			return true
		}
		if a == 192 && b == 168 {
			return true
		}
		if a == 172 && b >= 16 && b <= 31 {
			return true
		}
		if d == 0 || d == 255 {
			return true
		}
	}
	return false
}

func isValidPublicHostname(host string, allowSingleLabel bool) bool {
	parts := strings.Split(strings.TrimSuffix(host, "."), ".")
	if len(parts) < 2 {
		return allowSingleLabel && len(parts) == 1 && len(parts[0]) > 0
	}
	tld := parts[len(parts)-1]
	if len(tld) < 2 {
		return false
	}
	for _, r := range tld {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r >= 0xa1 {
			continue
		}
		return false
	}
	for _, label := range parts[:len(parts)-1] {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i, r := range label {
			isAlnum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r >= 0xa1
			if isAlnum {
				continue
			}
			if (r == '-' || r == '_') && i > 0 && i < len(label)-1 {
				continue
			}
			return false
		}
	}
	return true
}

// AddProtocol prepends "https://" when raw lacks an explicit RFC 3986 scheme
// or protocol-relative prefix.
func AddProtocol(raw string) string {
	if customSchemeRegex.MatchString(raw) {
		return raw
	}
	return "https://" + raw
}

// RemoveWWW strips a leading "www." prefix from host (case-insensitive).
func RemoveWWW(host string) string {
	if len(host) >= 4 && strings.EqualFold(host[:4], "www.") {
		return host[4:]
	}
	return host
}

// HostWithoutPort lowercases hostHeader and removes any trailing numeric :port.
func HostWithoutPort(hostHeader string) string {
	h := strings.ToLower(strings.TrimSpace(hostHeader))
	if h == "" {
		return ""
	}
	if idx := strings.LastIndexByte(h, ':'); idx != -1 {
		if !strings.Contains(h[idx+1:], "]") {
			portPart := h[idx+1:]
			allDigits := len(portPart) > 0
			for i := 0; i < len(portPart); i++ {
				if portPart[i] < '0' || portPart[i] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				h = h[:idx]
			}
		}
	}
	return h
}
