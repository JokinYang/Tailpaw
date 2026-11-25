// Package audit records what reaches the agent's SSH server: who connected,
// how they authenticated, and what they ran. It is one JSON object per line,
// so the file can be followed with tail and searched with ordinary tools.
package audit

import (
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"
)

// Event is one audit record. Which fields are set depends on Type.
type Event struct {
	Time   time.Time `json:"time"`
	Type   string    `json:"type"`             // connect, auth, enroll, session, task, forward
	Origin string    `json:"origin,omitempty"` // lan, tunnel-wan, tunnel-lan
	Remote string    `json:"remote,omitempty"` // address the connection came from
	// Peer is the tunnel node key a connection came through, for one that
	// came through a tunnel.
	Peer string `json:"peer,omitempty"`
	User string `json:"user,omitempty"` // account name the client asked for

	// Outcome is ok, denied or failed.
	Outcome string `json:"outcome,omitempty"`
	// Client is the enrolled client's name, when the connection is one.
	Client string `json:"client,omitempty"`
	// Key is the SHA-256 fingerprint of the public key involved.
	Key string `json:"key,omitempty"`
	// Detail says what happened: the auth method, the subsystem, the
	// command, the forward target, or why something was refused.
	Detail string `json:"detail,omitempty"`
	// Task is the id of the task an event is about: a command which a
	// session started as one, which is how the tailpaw subsystem runs
	// them. What became of the task is in the device's task records.
	Task string `json:"task,omitempty"`

	ExitCode   *int  `json:"exit_code,omitempty"`
	DurationMS int64 `json:"duration_ms,omitempty"`
}

// Logger appends events to a file. A nil *Logger discards everything, so
// callers need not check for one.
type Logger struct {
	mu     sync.Mutex
	w      io.Writer
	closer io.Closer
	err    error // the first write that failed
}

// Open opens path for appending, creating it. The file is readable by its
// owner only.
func Open(path string) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return New(f), nil
}

// New writes events to w, which is closed by Close if it is an io.Closer.
func New(w io.Writer) *Logger {
	l := &Logger{w: w}
	if c, ok := w.(io.Closer); ok {
		l.closer = c
	}
	return l
}

// Log appends e. Time is filled in when zero. A failed write is returned
// and remembered; the log keeps trying, so a transient failure costs only
// the events it covered.
func (l *Logger) Log(e Event) error {
	if l == nil {
		return nil
	}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.w.Write(append(line, '\n')); err != nil {
		if l.err == nil {
			l.err = err
		}
		return err
	}
	return nil
}

// Err reports the first write that failed, if any.
func (l *Logger) Err() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

// Close closes the underlying file, if the logger owns one.
func (l *Logger) Close() error {
	if l == nil || l.closer == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.closer.Close()
}
