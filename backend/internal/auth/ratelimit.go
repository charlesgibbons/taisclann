package auth

import (
	"sync"
	"time"
)

// Limiter is a sliding-window limiter for sign-in attempts, keyed by client
// address and by account name, so neither password spraying from one address
// nor guessing one account from many addresses goes unchecked.
type Limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string][]time.Time
}

func NewLimiter(max int, window time.Duration) *Limiter {
	return &Limiter{max: max, window: window, hits: map[string][]time.Time{}}
}

// Allow records an attempt for each key and reports whether all are within
// the limit.
func (l *Limiter) Allow(keys ...string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	ok := true
	for _, k := range keys {
		if k == "" {
			continue
		}
		recent := l.hits[k][:0]
		for _, t := range l.hits[k] {
			if now.Sub(t) < l.window {
				recent = append(recent, t)
			}
		}
		if len(recent) >= l.max {
			ok = false
		}
		l.hits[k] = append(recent, now)
	}
	// Keep the map bounded.
	if len(l.hits) > 50_000 {
		for k, ts := range l.hits {
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) > l.window {
				delete(l.hits, k)
			}
		}
	}
	return ok
}

// Blocked reports whether key has reached max recent failures, without
// recording anything.
func (l *Limiter) Blocked(key string, max int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	n := 0
	for _, t := range l.hits[key] {
		if now.Sub(t) < l.window {
			n++
		}
	}
	return n >= max
}

// Fail records a failed attempt against each key.
func (l *Limiter) Fail(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for _, k := range keys {
		if k != "" {
			l.hits[k] = append(l.hits[k], now)
		}
	}
}

// Reset clears the keys after a successful sign-in.
func (l *Limiter) Reset(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		delete(l.hits, k)
	}
}
