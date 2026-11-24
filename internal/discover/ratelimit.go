package discover

import (
	"sync"
	"time"
)

// rateLimiter is a token bucket: up to burst events at once, then a steady
// perSecond. It bounds what an agent can be made to send to an address of a
// stranger's choosing, so it drops rather than delays.
type rateLimiter struct {
	mu     sync.Mutex
	now    func() time.Time
	perSec float64
	burst  float64
	tokens float64
	last   time.Time
}

func newRateLimiter(perSecond float64, burst int, now func() time.Time) *rateLimiter {
	return &rateLimiter{
		now:    now,
		perSec: perSecond,
		burst:  float64(burst),
		tokens: float64(burst), // a full bucket, so a burst of probes is all answered
	}
}

// allow takes a token when there is one.
func (l *rateLimiter) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if elapsed := now.Sub(l.last); elapsed > 0 {
		l.tokens = min(l.burst, l.tokens+float64(elapsed)/float64(time.Second)*l.perSec)
	}
	l.last = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}
