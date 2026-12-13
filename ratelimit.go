package shortener

import (
	"sync"
	"time"
)

type rateEntry struct {
	count   int
	expires time.Time
}

// RateLimiter is a lightweight thread-safe in-memory fixed-window rate limiter
// suitable for protecting link creation and redirect endpoints.
type RateLimiter struct {
	enabled bool
	mu      sync.Mutex
	buckets map[string]*rateEntry
	stopCh  chan struct{}
	once    sync.Once
	now     func() time.Time
}

// NewRateLimiter creates a RateLimiter. When enabled is false, Allow always
// permits requests. Call Close when finished to stop background eviction.
func NewRateLimiter(enabled bool) *RateLimiter {
	l := &RateLimiter{
		enabled: enabled,
		buckets: make(map[string]*rateEntry),
		stopCh:  make(chan struct{}),
	}
	if enabled {
		go l.cleanupLoop()
	}
	return l
}

func (l *RateLimiter) currentTime() time.Time {
	if l != nil && l.now != nil {
		return l.now()
	}
	return time.Now()
}

// Close stops the background cleanup goroutine.
func (l *RateLimiter) Close() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		close(l.stopCh)
	})
}

func (l *RateLimiter) cleanupLoop() {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			now := l.currentTime()
			l.mu.Lock()
			for k, e := range l.buckets {
				if now.After(e.expires) {
					delete(l.buckets, k)
				}
			}
			l.mu.Unlock()
		case <-l.stopCh:
			return
		}
	}
}

// Allow checks and increments the counter for key within window.
// Returns (allowed, remaining, resetTime).
func (l *RateLimiter) Allow(key string, limit int, window time.Duration) (bool, int, time.Time) {
	now := l.currentTime()
	if l == nil || !l.enabled || limit <= 0 {
		return true, limit, now.Add(window)
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	e, ok := l.buckets[key]
	if !ok || !now.Before(e.expires) {
		e = &rateEntry{count: 0, expires: now.Add(window)}
		l.buckets[key] = e
	}
	e.count++
	rem := limit - e.count
	if rem < 0 {
		rem = 0
	}
	return e.count <= limit, rem, e.expires
}
