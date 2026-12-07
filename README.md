# laravel-go-shortener

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-shortener.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-shortener)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Reusable shortlink redirect and analytics kit for Go and [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-shortener
```

## Features

- **Multi-segment channel prefix resolver:** Parses `/slug`, `/x/slug`, `/x/yt/slug`, and trailing `+` info paths while protecting preserved single-segment routes.
- **Target-wins query merge & safe redirects:** `BuildTarget` and `BuildSafeTarget` merge incoming query parameters and inject `utm_source` from channel prefixes without overwriting target parameters, while rejecting `javascript:`, `data:`, CRLF header injection, protocol-relative open redirects, and private/loopback IP targets.
- **`ADMIN_HOSTS` strict host & CSP gate:** `HostGateMiddleware` / `LaravelHostGate` isolates public short domains with `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `GET`/`HEAD` read-only enforcement, and strict shortlink path matching.
- **Async buffered visit worker queue:** Non-blocking `VisitQueue` with configurable workers, automatic bot filtering, `Flush(ctx)`, and graceful `Close(ctx)` draining.
- **UA / Browser / OS / Device & Referrer parser:** Zero-dependency parsing for browsers, operating systems, device classes (`desktop`/`mobile`/`tablet`/`bot`), normalized referrers, and ISO country codes.
- **Hourly JSON rollup aggregator:** Thread-safe `RollupAggregator` and pure `AggregateBuckets` computing `lastDay` (24h), `lastWeek` (7d), `lastMonth` (30d), and `lastYear` (12m) breakdowns.
- **Laravel for Go integration:** First-class `laravel.Package` registering `*VisitQueue`, `*RollupAggregator`, and optional global `ADMIN_HOSTS` middleware.

## Quick Start

```go
package main

import (
	"context"
	"net/http"

	shortener "github.com/kitze/laravel-go-shortener"
)

func main() {
	agg := shortener.NewRollupAggregator()
	queue := shortener.NewVisitQueue(agg, shortener.VisitQueueConfig{Workers: 4})
	defer queue.Close(context.Background())

	resolver := shortener.LinkResolverFunc(func(ctx context.Context, host, slug string) (*shortener.Link, error) {
		if slug == "demo" {
			return &shortener.Link{
				ID:      "lnk_demo",
				Address: "demo",
				Target:  "https://example.com/pricing?plan=pro",
			}, nil
		}
		return nil, nil
	})

	gate := shortener.HostGateMiddleware(shortener.HostGateConfig{
		AdminHosts:    shortener.ParseAdminHosts("admin.short.io"),
		PublicHandler: shortener.RedirectHandler(resolver, queue, shortener.RedirectOptions{}),
	})

	_ = http.ListenAndServe(":8080", gate(http.NotFoundHandler()))
}
```

## Laravel for Go Integration

Register the package in `bootstrap/app.go`:

```go
package bootstrap

import (
	"context"

	shortener "github.com/kitze/laravel-go-shortener"
	laravel "go.laravel.com"
)

func Options(resolver shortener.LinkResolver) laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			shortener.New(func(cfg *shortener.Config) {
				cfg.MountGlobalHostGate = true
				cfg.Resolver = resolver
			}),
		},
	}
}

// Retrieve inside any route handler:
// queue := shortener.QueueFrom(r.Context())
// stats := shortener.AggregatorFrom(r.Context()).Stats(linkID, time.Now().UTC())
```

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `SHORTENER_ADMIN_HOSTS` / `ADMIN_HOSTS` | `""` | Comma-separated hostnames allowed to access admin/API routes |
| `SHORTENER_PUBLIC_CSP` | `default-src 'none'; frame-ancestors 'none'` | Strict CSP header applied to public shortlink host responses |
| `SHORTENER_WORKERS` | `4` | Async visit queue worker count |
| `SHORTENER_BUFFER_SIZE` | `4096` | Async visit channel buffer capacity |
| `SHORTENER_PROCESS_TIMEOUT_SECONDS` | `10` | Per-visit sink timeout |
| `SHORTENER_SKIP_BOTS` | `true` | Skip recording visits from bots/crawlers |
| `SHORTENER_ESCAPE_REFERRER_DOTS` | `false` | Escape `.` as `[dot]` in stored referrer keys |
| `SHORTENER_DROP_WHEN_FULL` | `false` | Drop instead of overflow-spawning when buffer fills |
| `SHORTENER_TRUST_PROXY` | `false` | Trust `X-Forwarded-For` / `X-Real-IP` for client IP |

## API Overview

- **Paths & Targets:** `ResolvePath`, `BuildTarget`, `BuildSafeTarget`, `ValidateRedirectURL`, `IsValidWebURL`, `IsValidTargetURL`, `IsPreservedURL`, `RandomSlug`, `IsValidSlug`
- **Host Gate & Redirect:** `ParseAdminHosts`, `IsAdminHost`, `HostGateMiddleware`, `LaravelHostGate`, `IsPublicHost`, `RedirectHandler`, `LinkResolver`
- **Parsing:** `ParseUserAgent`, `ParseBrowser`, `ParseOS`, `ParseDevice`, `IsBot`, `ParseReferrer`, `ParseReferrerEscaped`, `ParseCountry`, `ClientIP`
- **Async Queue & Rollups:** `VisitQueue`, `NewVisitQueue`, `VisitSink`, `RollupAggregator`, `NewRollupAggregator`, `AggregateBuckets`, `HourlyBucket`, `StatsResponse`, `MarshalCountMap`, `UnmarshalCountMap`
- **Rate Limiting & Laravel:** `RateLimiter`, `NewRateLimiter`, `New`, `Package`, `Config`, `From`, `QueueFrom`, `AggregatorFrom`

## Verification

```bash
gofmt -l .
go vet ./...
go test -count=1 -race ./...
```

## License

MIT © 2026 Kitze. See [LICENSE](LICENSE).
