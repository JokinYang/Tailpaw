package agent

import (
	"fmt"
	"sync"
	"time"
)

// logRingLines is how many lines the agent keeps for `tailpaw agent logs`.
// An agent started at login has no terminal for its diagnostics, so this
// is where they go.
const logRingLines = 4000

// logRing is a log that keeps its last lines in memory. Each logger it
// hands out writes to the ring and, when given one, through to a sink of
// the caller's, so that a foreground agent still prints what happens.
type logRing struct {
	mu    sync.Mutex
	lines []string
	max   int
}

func newLogRing(max int) *logRing {
	return &logRing{max: max}
}

// add returns a logger that writes to the ring and to out, which may be
// nil. Lines carry the time, to the millisecond.
func (l *logRing) add(out func(format string, args ...any)) func(format string, args ...any) {
	return func(format string, args ...any) {
		line := time.Now().Format("2006-01-02 15:04:05.000 ") + fmt.Sprintf(format, args...)
		l.mu.Lock()
		if len(l.lines) >= l.max {
			l.lines = append(l.lines[:0], l.lines[len(l.lines)-l.max+1:]...)
		}
		l.lines = append(l.lines, line)
		l.mu.Unlock()
		if out != nil {
			out("%s", line)
		}
	}
}

// tail returns the last n lines, or all of them when n is not positive.
func (l *logRing) tail(n int) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n <= 0 || n > len(l.lines) {
		n = len(l.lines)
	}
	return append([]string(nil), l.lines[len(l.lines)-n:]...)
}
