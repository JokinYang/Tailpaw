package sshserver

import (
	"bytes"
	"sync"
	"testing"
	"time"
)

func TestLimiterBlocksAfterTheLimitAndRecovers(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	l := newLimiter(3, time.Minute, 5*time.Minute)
	l.now = func() time.Time { return now }

	l.fail("a")
	l.fail("a")
	l.fail("b")
	if l.blocked("a") || l.blocked("b") {
		t.Error("blocked before the limit")
	}
	l.fail("a")
	if !l.blocked("a") {
		t.Error("not blocked at the limit")
	}
	// Other sources are unaffected.
	if l.blocked("b") || l.blocked("tunnel") {
		t.Error("another source was blocked")
	}

	// The block ends.
	now = now.Add(5 * time.Minute)
	if l.blocked("a") {
		t.Error("still blocked after the block should have ended")
	}

	// Failures age out of the window.
	l.fail("c")
	now = now.Add(61 * time.Second)
	l.fail("c")
	l.fail("c")
	if l.blocked("c") {
		t.Error("a failure older than the window still counted")
	}

	// A success clears the record.
	l.fail("d")
	l.fail("d")
	l.reset("d")
	l.fail("d")
	l.fail("d")
	if l.blocked("d") {
		t.Error("failures before a success still counted")
	}
}

func TestTruncateKeepsCharactersWhole(t *testing.T) {
	for _, tc := range []struct {
		in   string
		n    int
		want string
	}{
		{"short", 10, "short"},
		{"exactly-8", 9, "exactly-8"},
		{"a longer string", 4, "a lo…"},
		{"中文中文", 5, "中…"}, // the cut falls inside a character, so back up
		{"", 4, ""},
	} {
		if got := truncate(tc.in, tc.n); got != tc.want {
			t.Errorf("truncate(%q, %d) = %q, want %q", tc.in, tc.n, got, tc.want)
		}
	}
}

// outputBuffer collects output that arrives on two streams at once: the
// client library copies stdout and stderr in separate goroutines.
type outputBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *outputBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *outputBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
