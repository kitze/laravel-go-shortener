package shortener

import (
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// UserAgentInfo contains normalized browser, OS, device, and bot signals.
type UserAgentInfo struct {
	Browser string `json:"browser"`
	OS      string `json:"os"`
	Device  string `json:"device"`
	IsBot   bool   `json:"isBot"`
}

// botRegex covers common bots, crawlers, link previewers, headless browsers, and CLI fetchers.
var botRegex = regexp.MustCompile(`(?i)(` + strings.Join([]string{
	`bot\b`, `\bbot[^a-z]`, `crawler`, `spider`, `slurp`, `mediapartners`, `adsbot`,
	`facebookexternalhit`, `facebot`, `twitterbot`, `whatsapp`, `telegrambot`, `discordbot`,
	`slackbot`, `linkedinbot`, `pinterest`, `embedly`, `quora link preview`, `showyoubot`,
	`outbrain`, `vkshare`, `w3c_validator`, `baiduspider`, `bingpreview`, `duckduckbot`,
	`yandex`, `sogou`, `exabot`, `ia_archiver`, `applebot`, `semrush`, `ahrefs`, `mj12bot`,
	`dotbot`, `petalbot`, `bytespider`, `gptbot`, `claudebot`, `anthropic-ai`, `oai-searchbot`,
	`perplexitybot`, `ccbot`, `amazonbot`, `meta-externalagent`, `google-inspectiontool`,
	`googleother`, `google-extended`, `headlesschrome`, `phantomjs`, `puppeteer`, `playwright`,
	`lighthouse`, `pingdom`, `uptimerobot`, `statuscake`, `datadog`, `newrelic`, `site24x7`,
	`python-requests`, `python-urllib`, `aiohttp`, `httpx`, `scrapy`, `libwww-perl`, `wget`,
	`curl/`, `go-http-client`, `java/`, `apache-httpclient`, `okhttp`, `axios/`, `node-fetch`,
	`undici`, `postmanruntime`, `insomnia`, `httpie`, `feedfetcher`, `feedly`, `flipboard`,
	`tumblr`, `skypeuripreview`, `nuzzel`, `bitlybot`, `redditbot`, `snapchat`, `viber`,
}, "|") + `)`)

// IsBot reports whether ua belongs to a known bot, crawler, link previewer, or HTTP client.
func IsBot(ua string) bool {
	if strings.TrimSpace(ua) == "" {
		return false
	}
	return botRegex.MatchString(ua)
}

// ParseBrowser classifies a User-Agent string into one of:
// "chrome", "edge", "firefox", "ie", "opera", "safari", or "other".
func ParseBrowser(ua string) string {
	l := strings.ToLower(ua)
	switch {
	case strings.Contains(l, "msie") || strings.Contains(l, "trident/"):
		return "ie"
	case strings.Contains(l, "edg/") || strings.Contains(l, "edge/") || strings.Contains(l, "edga/") || strings.Contains(l, "edgios/"):
		return "edge"
	case strings.Contains(l, "opr/") || strings.Contains(l, "opera"):
		return "opera"
	case strings.Contains(l, "firefox/") || strings.Contains(l, "fxios/"):
		return "firefox"
	case strings.Contains(l, "chrome/") || strings.Contains(l, "crios/") || strings.Contains(l, "chromium/"):
		return "chrome"
	case strings.Contains(l, "safari/"):
		return "safari"
	default:
		return "other"
	}
}

// ParseOS classifies a User-Agent string into one of:
// "windows", "ios", "android", "macos", "linux", or "other".
func ParseOS(ua string) string {
	l := strings.ToLower(ua)
	switch {
	case strings.Contains(l, "windows"):
		return "windows"
	case strings.Contains(l, "iphone") || strings.Contains(l, "ipad") || strings.Contains(l, "ipod"):
		return "ios"
	case strings.Contains(l, "android"):
		return "android"
	case strings.Contains(l, "mac os x") || strings.Contains(l, "macintosh"):
		if strings.Contains(l, "mobile") {
			return "ios"
		}
		return "macos"
	case strings.Contains(l, "linux") || strings.Contains(l, "x11"):
		return "linux"
	default:
		return "other"
	}
}

// ParseDevice classifies a User-Agent string into one of:
// "bot", "tablet", "mobile", "desktop", or "other".
func ParseDevice(ua string) string {
	trimmed := strings.TrimSpace(ua)
	if trimmed == "" {
		return "other"
	}
	if IsBot(trimmed) {
		return "bot"
	}
	l := strings.ToLower(trimmed)
	switch {
	case strings.Contains(l, "ipad") || strings.Contains(l, "tablet") || strings.Contains(l, "kindle") || strings.Contains(l, "playbook") ||
		(strings.Contains(l, "android") && !strings.Contains(l, "mobile")):
		return "tablet"
	case strings.Contains(l, "iphone") || strings.Contains(l, "ipod") || strings.Contains(l, "mobile") ||
		strings.Contains(l, "windows phone") || strings.Contains(l, "blackberry") || strings.Contains(l, "opera mini"):
		return "mobile"
	case strings.Contains(l, "windows") || strings.Contains(l, "macintosh") || strings.Contains(l, "mac os x") ||
		strings.Contains(l, "x11") || strings.Contains(l, "linux") || strings.Contains(l, "cros"):
		return "desktop"
	default:
		return "other"
	}
}

// ParseUserAgent returns browser, OS, device, and bot classification in one pass.
func ParseUserAgent(ua string) UserAgentInfo {
	return UserAgentInfo{
		Browser: ParseBrowser(ua),
		OS:      ParseOS(ua),
		Device:  ParseDevice(ua),
		IsBot:   IsBot(ua),
	}
}

// ParseReferrer extracts the normalized hostname from a Referer URL (stripping
// "www.") or returns "Direct" when absent or unparseable.
func ParseReferrer(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "Direct"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "Direct"
	}
	host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	if host == "" {
		return "Direct"
	}
	return host
}

// ParseReferrerEscaped behaves like ParseReferrer but escapes "." to "[dot]"
// for Kutt/MongoDB-compatible dotted JSON key storage.
func ParseReferrerEscaped(raw string) string {
	host := ParseReferrer(raw)
	if host == "Direct" {
		return host
	}
	return strings.ReplaceAll(host, ".", "[dot]")
}

// ParseCountry normalizes a 2-letter ASCII ISO country header (e.g. CF-IPCountry)
// and maps missing, malformed, "XX", or "T1" values to "Unknown".
func ParseCountry(code string) string {
	c := strings.TrimSpace(code)
	if len(c) != 2 {
		return "Unknown"
	}
	a, b := c[0], c[1]
	isAlpha := func(ch byte) bool {
		return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
	}
	if !isAlpha(a) || !isAlpha(b) {
		return "Unknown"
	}
	upper := strings.ToUpper(c)
	if upper == "XX" {
		return "Unknown"
	}
	return upper
}

// ClientIP extracts the caller IP address, optionally honoring X-Forwarded-For
// and X-Real-IP when trustProxy is true.
func ClientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if idx := strings.IndexByte(xff, ','); idx != -1 {
				return strings.TrimSpace(xff[:idx])
			}
			return strings.TrimSpace(xff)
		}
		if xri := r.Header.Get("X-Real-IP"); xri != "" {
			return strings.TrimSpace(xri)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}
