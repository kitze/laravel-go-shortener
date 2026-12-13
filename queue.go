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
// Implementations must honor ctx cancellation and deadlines so processing
// timeouts and forced shutdowns complete promptly.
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
	// Concurrent sink calls never exceed Workers.
	Workers int
	// BufferSize is the primary queue capacity (default: 4096).
	BufferSize int
	// ProcessTimeout is the per-event sink timeout (default: 10s).
	ProcessTimeout time.Duration
	// SkipBots ignores bot User-Agents when true (default: true).
	SkipBots *bool
	// EscapeReferrerDots replaces "." with "[dot]" in Referrer when true.
	EscapeReferrerDots bool
	// DropWhenFull drops new visits as soon as BufferSize items are pending.
	// When false, bursts beyond BufferSize are buffered up to a bounded
	// overflow cap while keeping sink concurrency strictly bounded to Workers.
	DropWhenFull bool
	// OnError is invoked whenever VisitSink.RecordVisit returns an error.
	// Callbacks are dispatched on a bounded internal channel so a slow or
	// blocked callback never stalls visit workers.
	OnError func(visit ParsedVisit, err error)
}

type visitGen struct {
	remaining int
	done      chan struct{}
}

type queuedVisit struct {
	ev  VisitEvent
	gen *visitGen
}

type visitErrorItem struct {
	visit ParsedVisit
	err   error
}

// VisitQueue processes shortlink visit analytics asynchronously so redirects
// remain non-blocking, with snapshot Flush and graceful Close draining.
type VisitQueue struct {
	sink       VisitSink
	cfg        VisitQueueConfig
	skipBots   bool
	maxPending int

	mu         sync.Mutex
	cond       *sync.Cond
	pending    []queuedVisit
	head       int
	closed     bool
	currentGen *visitGen
	sealedGens []*visitGen

	baseCtx    context.Context
	baseCancel context.CancelFunc

	errCh chan visitErrorItem
	errWG sync.WaitGroup

	wg      sync.WaitGroup
	once    sync.Once
	drained chan struct{}

	enqueued    atomic.Int64
	processed   atomic.Int64
	dropped     atomic.Int64
	skippedBots atomic.Int64
	errors      atomic.Int64
}

// NewVisitQueue starts worker goroutines reading from a bounded FIFO queue.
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

	maxPending := cfg.BufferSize
	if !cfg.DropWhenFull {
		maxPending = cfg.BufferSize * 16
		if maxPending < 4096 {
			maxPending = 4096
		}
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())
	q := &VisitQueue{
		sink:       sink,
		cfg:        cfg,
		skipBots:   skipBots,
		maxPending: maxPending,
		baseCtx:    baseCtx,
		baseCancel: baseCancel,
		drained:    make(chan struct{}),
	}
	q.cond = sync.NewCond(&q.mu)

	if cfg.OnError != nil {
		errBuf := cfg.BufferSize
		if errBuf < 64 {
			errBuf = 64
		}
		q.errCh = make(chan visitErrorItem, errBuf)
		q.errWG.Add(1)
		go func() {
			defer q.errWG.Done()
			for item := range q.errCh {
				q.cfg.OnError(item.visit, item.err)
			}
		}()
	}

	for i := 0; i < cfg.Workers; i++ {
		q.wg.Add(1)
		go q.worker()
	}
	return q
}

// Enqueue submits a visit event without blocking the caller. It returns true if
// accepted for processing, or false if the queue is closed, the event was a
// filtered bot, or the queue capacity was reached.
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

	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return false
	}
	if len(q.pending)-q.head >= q.maxPending {
		q.mu.Unlock()
		q.dropped.Add(1)
		return false
	}
	if q.currentGen == nil {
		q.currentGen = &visitGen{done: make(chan struct{})}
	}
	gen := q.currentGen
	gen.remaining++
	q.pending = append(q.pending, queuedVisit{ev: ev, gen: gen})
	q.enqueued.Add(1)
	q.cond.Signal()
	q.mu.Unlock()
	return true
}

// Flush waits until all visits accepted before Flush was called finish
// processing, or returns ctx.Err() if ctx expires first. Visits enqueued after
// Flush begins do not extend the wait.
func (q *VisitQueue) Flush(ctx context.Context) error {
	if q == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	q.mu.Lock()
	waitChans := make([]<-chan struct{}, 0, len(q.sealedGens)+1)
	for _, g := range q.sealedGens {
		waitChans = append(waitChans, g.done)
	}
	if q.currentGen != nil && q.currentGen.remaining > 0 {
		q.sealedGens = append(q.sealedGens, q.currentGen)
		waitChans = append(waitChans, q.currentGen.done)
		q.currentGen = nil
	}
	q.mu.Unlock()

	for _, ch := range waitChans {
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// Close stops accepting new visits and drains all buffered and in-flight work
// until completion or ctx cancellation. Safe to call multiple times.
func (q *VisitQueue) Close(ctx context.Context) error {
	if q == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	q.startClose(false)
	select {
	case <-q.drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ForceClose stops accepting new visits, cancels the parent context of any
// in-flight sink calls, and waits for workers to exit or ctx cancellation.
func (q *VisitQueue) ForceClose(ctx context.Context) error {
	if q == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	q.startClose(true)
	select {
	case <-q.drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (q *VisitQueue) startClose(cancelInFlight bool) {
	if cancelInFlight {
		q.baseCancel()
	}
	q.once.Do(func() {
		q.mu.Lock()
		q.closed = true
		q.cond.Broadcast()
		q.mu.Unlock()

		go func() {
			q.wg.Wait()
			q.baseCancel()
			if q.errCh != nil {
				close(q.errCh)
				q.errWG.Wait()
			}
			close(q.drained)
		}()
	})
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
	for {
		q.mu.Lock()
		for len(q.pending)-q.head == 0 && !q.closed {
			q.cond.Wait()
		}
		if len(q.pending)-q.head == 0 && q.closed {
			q.mu.Unlock()
			return
		}
		item := q.pending[q.head]
		q.pending[q.head] = queuedVisit{}
		q.head++
		if q.head == len(q.pending) {
			q.pending = q.pending[:0]
			q.head = 0
		} else if q.head >= 64 && q.head*2 >= len(q.pending) {
			n := copy(q.pending, q.pending[q.head:])
			clear(q.pending[n:])
			q.pending = q.pending[:n]
			q.head = 0
		}
		q.mu.Unlock()

		q.process(item.ev)
		q.markDone(item.gen)
	}
}

func (q *VisitQueue) markDone(gen *visitGen) {
	q.mu.Lock()
	gen.remaining--
	if gen.remaining == 0 {
		close(gen.done)
		if q.currentGen == gen {
			q.currentGen = nil
		} else {
			for i, g := range q.sealedGens {
				if g == gen {
					q.sealedGens = append(q.sealedGens[:i], q.sealedGens[i+1:]...)
					break
				}
			}
		}
	}
	q.mu.Unlock()
}

func (q *VisitQueue) notifyError(visit ParsedVisit, err error) {
	if q.errCh == nil {
		return
	}
	select {
	case q.errCh <- visitErrorItem{visit: visit, err: err}:
	default:
		// Error callback channel is saturated; drop notification so visit workers stay bounded.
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
		if err := q.baseCtx.Err(); err != nil {
			q.errors.Add(1)
			q.notifyError(parsed, err)
			return
		}
		ctx, cancel := context.WithTimeout(q.baseCtx, q.cfg.ProcessTimeout)
		err := q.sink.RecordVisit(ctx, parsed)
		cancel()
		if err != nil {
			q.errors.Add(1)
			q.notifyError(parsed, err)
			return
		}
	}
	q.processed.Add(1)
}
