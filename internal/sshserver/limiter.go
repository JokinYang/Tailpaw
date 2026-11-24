package sshserver

import (
	"sync"
	"time"
)

// limiter blocks a source for a while after it has failed to authenticate
// too often. A source is a LAN address, or the tunnels as a whole.
type limiter struct {
	mu           sync.Mutex
	now          func() time.Time
	failures     map[string][]time.Time
	blockedUntil map[string]time.Time
	limit        int
	window       time.Duration
	blockFor     time.Duration
}

func newLimiter(limit int, window, blockFor time.Duration) *limiter {
	return &limiter{
		now:          time.Now,
		failures:     map[string][]time.Time{},
		blockedUntil: map[string]time.Time{},
		limit:        limit,
		window:       window,
		blockFor:     blockFor,
	}
}

func (l *limiter) blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	until, ok := l.blockedUntil[key]
	return ok && l.now().Before(until)
}

// fail records a failure and blocks the source when it has reached the
// limit within the window.
func (l *limiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	var recent []time.Time
	for _, at := range l.failures[key] {
		if now.Sub(at) < l.window {
			recent = append(recent, at)
		}
	}
	recent = append(recent, now)
	if len(recent) >= l.limit {
		delete(l.failures, key)
		l.blockedUntil[key] = now.Add(l.blockFor)
		return
	}
	l.failures[key] = recent
}

// reset forgets a source's failures, after a successful authentication.
func (l *limiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, key)
	delete(l.blockedUntil, key)
}
