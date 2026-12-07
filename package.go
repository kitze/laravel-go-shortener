package shortener

import (
	"context"
	"net/http"
	"time"

	laravel "go.laravel.com"
)

// Config configures the shortener Laravel for Go package.
type Config struct {
	AdminHosts          []string
	StrictEmptyAdmin    bool
	PublicCSP           string
	Workers             int
	BufferSize          int
	ProcessTimeout      time.Duration
	SkipBots            *bool
	EscapeReferrerDots  bool
	DropWhenFull        bool
	TrustProxy          bool
	MountGlobalHostGate bool
	Validation          ValidationOptions
	Resolve             ResolveOptions
	RedirectStatusCode  int
	Sink                VisitSink
	Resolver            LinkResolver
	PublicHandler       http.Handler
	OnVisitError        func(visit ParsedVisit, err error)
}

// Package integrates the shortener kit (VisitQueue, RollupAggregator, and
// optional ADMIN_HOSTS HostGate middleware) into a Laravel for Go application.
type Package struct {
	configure  []func(*Config)
	cfg        Config
	queue      *VisitQueue
	aggregator *RollupAggregator
}

// New creates a new shortener Laravel package.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

// Register reads SHORTENER_* / ADMIN_HOSTS environment variables, constructs
// the VisitQueue and default RollupAggregator, registers services, and
// optionally prepends the ADMIN_HOSTS host/CSP gate to global middleware.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	rawAdminHosts := env.String("SHORTENER_ADMIN_HOSTS", env.String("ADMIN_HOSTS", ""))
	skipBots := env.Bool("SHORTENER_SKIP_BOTS", true)

	cfg := Config{
		AdminHosts:         ParseAdminHosts(rawAdminHosts),
		PublicCSP:          env.String("SHORTENER_PUBLIC_CSP", DefaultPublicCSP),
		Workers:            env.Int("SHORTENER_WORKERS", 4),
		BufferSize:         env.Int("SHORTENER_BUFFER_SIZE", 4096),
		ProcessTimeout:     time.Duration(env.Int("SHORTENER_PROCESS_TIMEOUT_SECONDS", 10)) * time.Second,
		SkipBots:           &skipBots,
		EscapeReferrerDots: env.Bool("SHORTENER_ESCAPE_REFERRER_DOTS", false),
		DropWhenFull:       env.Bool("SHORTENER_DROP_WHEN_FULL", false),
		TrustProxy:         env.Bool("SHORTENER_TRUST_PROXY", false),
		RedirectStatusCode: http.StatusFound,
	}

	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}

	agg := NewRollupAggregator()
	sink := cfg.Sink
	if sink == nil {
		sink = agg
	}
	queue := NewVisitQueue(sink, VisitQueueConfig{
		Workers:            cfg.Workers,
		BufferSize:         cfg.BufferSize,
		ProcessTimeout:     cfg.ProcessTimeout,
		SkipBots:           cfg.SkipBots,
		EscapeReferrerDots: cfg.EscapeReferrerDots,
		DropWhenFull:       cfg.DropWhenFull,
		OnError:            cfg.OnVisitError,
	})

	p.cfg = cfg
	p.aggregator = agg
	p.queue = queue

	app.Services(p)
	app.Services(queue)
	app.Services(agg)

	if cfg.MountGlobalHostGate {
		pubHandler := cfg.PublicHandler
		if pubHandler == nil && cfg.Resolver != nil {
			pubHandler = RedirectHandler(cfg.Resolver, queue, RedirectOptions{
				StatusCode: cfg.RedirectStatusCode,
				TrustProxy: cfg.TrustProxy,
				Resolve:    cfg.Resolve,
				Validation: cfg.Validation,
			})
		}
		gate := LaravelHostGate(HostGateConfig{
			AdminHosts:    cfg.AdminHosts,
			StrictEmpty:   cfg.StrictEmptyAdmin,
			PublicCSP:     cfg.PublicCSP,
			PublicHandler: pubHandler,
		})
		app.Middleware(func(m *laravel.Middleware) {
			m.Global.Prepend(gate)
		})
	}

	return nil
}

// Queue returns the package's async VisitQueue.
func (p *Package) Queue() *VisitQueue { return p.queue }

// Aggregator returns the package's in-memory RollupAggregator.
func (p *Package) Aggregator() *RollupAggregator { return p.aggregator }

// Config returns the active Config.
func (p *Package) Config() Config { return p.cfg }

// Close gracefully drains the package's VisitQueue.
func (p *Package) Close(ctx context.Context) error {
	if p.queue == nil {
		return nil
	}
	return p.queue.Close(ctx)
}

// From retrieves the registered *Package from ctx.
func From(ctx context.Context) *Package {
	return laravel.ServicesOf[*Package](ctx)
}

// QueueFrom retrieves the registered *VisitQueue from ctx.
func QueueFrom(ctx context.Context) *VisitQueue {
	return laravel.ServicesOf[*VisitQueue](ctx)
}

// AggregatorFrom retrieves the registered *RollupAggregator from ctx.
func AggregatorFrom(ctx context.Context) *RollupAggregator {
	return laravel.ServicesOf[*RollupAggregator](ctx)
}
