package discover

import (
	"testing"
	"time"
)

func TestRateLimiter(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return now }
	l := newRateLimiter(10, 3, clock)

	// The burst is there at once, and nothing beyond it.
	for range 3 {
		if !l.allow() {
			t.Fatal("an event within the burst was refused")
		}
	}
	if l.allow() {
		t.Fatal("a fourth event in a burst of three was allowed")
	}

	// Then tokens come back at the rate, fractions kept: 60 ms is 0.6 of
	// a token at 10 a second, which is not one yet.
	now = now.Add(60 * time.Millisecond)
	if l.allow() {
		t.Fatal("an event was allowed before a token had refilled")
	}
	now = now.Add(42 * time.Millisecond)
	if !l.allow() {
		t.Fatal("an event was refused after a whole token had refilled")
	}
	now = now.Add(100 * time.Millisecond)
	if !l.allow() {
		t.Fatal("a token did not refill in 100 ms")
	}

	// Time passing adds up to the burst, never beyond it.
	now = now.Add(time.Hour)
	for range 3 {
		if !l.allow() {
			t.Fatal("an event within the burst was refused after an hour")
		}
	}
	if l.allow() {
		t.Fatal("the bucket held more than the burst")
	}

	// A clock that steps backwards gives nothing.
	now = now.Add(-2 * time.Hour)
	if l.allow() {
		t.Fatal("a clock step backwards refilled tokens")
	}
}
