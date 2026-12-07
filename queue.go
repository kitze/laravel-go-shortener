package shortener

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// VisitEvent is the raw click signal enqueued during a shortlink redirect.
type VisitEvent struct {
	LinkID    string
	UserID    string
	UserAgent string
	IP        string
	Country   string
	Referrer  string
	Source    string
	Timestamp time.Time
}

// ParsedVisit is a normalized, parsed visit passed to a VisitSink.
type ParsedVisit struct {
	LinkID    string    `json:"linkId"`
	UserID    string    `json:"userId,omitempty"`
	Browser   string    `json:"browser"`
	OS        string    `json:"os"`
	Device    string    `json:"device"`
	Country   string    `json:"country"`
	Referrer  string    `json:"referrer"`
	Source    string    `json:"source"`
	IP        string    `json:"ip,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// VisitSink persists or aggregates normalized visit events.
type VisitSink interface {
	RecordVisit(ctx context.Context, visit ParsedVisit) error
}

// VisitSinkFunc adapts a function to VisitSink.
type VisitSinkFunc func(ctx context.Context, visit ParsedVisit) error

func (f VisitSinkFunc) RecordVisit(ctx context.Context, visit ParsedVisit) error {
	return f(ctx, visit)
}

// QueueStats reports atomic counters for a VisitQueue.
type QueueStats struct {
	Enqueued    int64 `json:"enqueued"`
	Processed   int64 `json:"processed"`
	Dropped     int64 `json:"dropped"`
	SkippedBots int64 `json:"skippedBots"`
	Errors      int64 `json:"errors"`
}

// VisitQueueConfig configures an asynchronous buffered VisitQueue.
type VisitQueueConfig struct {
	// Workers is the number of background worker goroutines (default: 4).
	Workers int
	// BufferSize is the buffered channel capacity (default: 4096).
	BufferSize int
	// ProcessTimeout is the per-event sink timeout (default: 10s).
	ProcessTimeout time.Duration
	// SkipBots ignores bot User-Agents when true (default: true).
	SkipBots *bool
	// EscapeReferrerDots replaces "." with "[dot]" in Referrer when true.
	EscapeReferrerDots bool
	// DropWhenFull drops new visits instead of spawning overflow goroutines when the channel is full.
	DropWhenFull bool
	// OnError is invoked whenever VisitSink.RecordVisit returns an error.
	OnError func(visit ParsedVisit, err error)
}

// VisitQueue processes shortlink visit analytics asynchronously so redirects
// remain non-blocking, with Flush and graceful Close draining.
type VisitQueue struct {
	sink     VisitSink
	cfg      VisitQueueConfig
	skipBots bool

	jobs     chan VisitEvent
	wg       sync.WaitGroup
	inFlight sync.WaitGroup
	mu       sync.RWMutex
	closed   bool
	once     sync.Once

	enqueued    atomic.Int64
	processed   atomic.Int64
	dropped     atomic.Int64
	skippedBots atomic.Int64
	errors      atomic.Int64
}

// NewVisitQueue starts worker goroutines reading from a buffered channel.
func NewVisitQueue(sink VisitSink, cfg VisitQueueConfig) *VisitQueue {
	if cfg.Workers <= 0 {
		cfg.Workers = 4
	}
	if cfg.BufferSize <= 0 {
		cfg.BufferSize = 4096
	}
	if cfg.ProcessTimeout <= 0 {
		cfg.ProcessTimeout = 10 * time.Second
	}
	skipBots := true
	if cfg.SkipBots != nil {
		skipBots = *cfg.SkipBots
	}

	q := &VisitQueue{
		sink:     sink,
		cfg:      cfg,
		skipBots: skipBots,
		jobs:     make(chan VisitEvent, cfg.BufferSize),
	}
	for i := 0; i < cfg.Workers; i++ {
		q.wg.Add(1)
		go q.worker()
	}
	return q
}

// Enqueue submits a visit event without blocking the caller. It returns true if
// accepted for processing, or false if the queue is closed, the event was a
// filtered bot, or the buffer was full with DropWhenFull enabled.
func (q *VisitQueue) Enqueue(ev VisitEvent) bool {
	if q == nil {
		return false
	}
	if q.skipBots && IsBot(ev.UserAgent) {
		q.skippedBots.Add(1)
		return false
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}

	q.mu.RLock()
	defer q.mu.RUnlock()
	if q.closed {
		return false
	}

	q.inFlight.Add(1)
	select {
	case q.jobs <- ev:
		q.enqueued.Add(1)
		return true
	default:
		if q.cfg.DropWhenFull {
			q.inFlight.Done()
			q.dropped.Add(1)
			return false
		}
		q.enqueued.Add(1)
		go func() {
			defer q.inFlight.Done()
			q.process(ev)
		}()
		return true
	}
}

// Flush waits until all currently queued and in-flight visits finish processing,
// or returns ctx.Err() if ctx expires first.
func (q *VisitQueue) Flush(ctx context.Context) error {
	if q == nil {
		return nil
	}
	done := make(chan struct{})
	go func() {
		q.inFlight.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close stops accepting new visits and drains all buffered and in-flight work
// until completion or ctx cancellation.
func (q *VisitQueue) Close(ctx context.Context) error {
	if q == nil {
		return nil
	}
	q.once.Do(func() {
		q.mu.Lock()
		q.closed = true
		close(q.jobs)
		q.mu.Unlock()
	})
	done := make(chan struct{})
	go func() {
		q.wg.Wait()
		q.inFlight.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Stats returns a snapshot of queue counters.
func (q *VisitQueue) Stats() QueueStats {
	if q == nil {
		return QueueStats{}
	}
	return QueueStats{
		Enqueued:    q.enqueued.Load(),
		Processed:   q.processed.Load(),
		Dropped:     q.dropped.Load(),
		SkippedBots: q.skippedBots.Load(),
		Errors:      q.errors.Load(),
	}
}

func (q *VisitQueue) worker() {
	defer q.wg.Done()
	for ev := range q.jobs {
		q.process(ev)
		q.inFlight.Done()
	}
}

func (q *VisitQueue) process(ev VisitEvent) {
	ua := ParseUserAgent(ev.UserAgent)
	ref := ParseReferrer(ev.Referrer)
	if q.cfg.EscapeReferrerDots {
		ref = ParseReferrerEscaped(ev.Referrer)
	}
	source := strings.ToLower(strings.TrimSpace(ev.Source))
	if source == "" {
		source = "direct"
	}
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	} else {
		ts = ts.UTC()
	}

	parsed := ParsedVisit{
		LinkID:    ev.LinkID,
		UserID:    ev.UserID,
		Browser:   ua.Browser,
		OS:        ua.OS,
		Device:    ua.Device,
		Country:   ParseCountry(ev.Country),
		Referrer:  ref,
		Source:    source,
		IP:        ev.IP,
		Timestamp: ts,
	}

	if q.sink != nil {
		ctx, cancel := context.WithTimeout(context.Background(), q.cfg.ProcessTimeout)
		err := q.sink.RecordVisit(ctx, parsed)
		cancel()
		if err != nil {
			q.errors.Add(1)
			if q.cfg.OnError != nil {
				q.cfg.OnError(parsed, err)
			}
			return
		}
	}
	q.processed.Add(1)
}
