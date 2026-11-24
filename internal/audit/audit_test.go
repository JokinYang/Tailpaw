package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOpenAppendsJSONLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	fixed := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	code := 3
	for _, e := range []Event{
		{Type: "connect", Outcome: "ok", Origin: "lan", Remote: "127.0.0.1:5000"},
		{Type: "session", Outcome: "ok", Client: "laptop", Key: "SHA256:abc", Detail: "exec ls", ExitCode: &code, DurationMS: 42, Time: fixed},
	} {
		if err := l.Log(e); err != nil {
			t.Fatalf("Log: %v", err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if l.Err() != nil {
		t.Fatalf("Err: %v", l.Err())
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the log: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2:\n%s", len(lines), data)
	}
	var first Event
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("line 1 is not JSON: %v", err)
	}
	if first.Type != "connect" || first.Outcome != "ok" || first.Origin != "lan" || first.Remote != "127.0.0.1:5000" {
		t.Errorf("line 1 = %+v", first)
	}
	if first.Time.IsZero() {
		t.Error("Log did not fill in the time")
	}
	var second Event
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatalf("line 2 is not JSON: %v", err)
	}
	if second.ExitCode == nil || *second.ExitCode != 3 || second.DurationMS != 42 || !second.Time.Equal(fixed) {
		t.Errorf("line 2 = %+v", second)
	}
	// Empty fields are left out, so the lines stay short.
	for _, field := range []string{`"client"`, `"exit_code"`, `"detail"`} {
		if strings.Contains(lines[0], field) {
			t.Errorf("line 1 carries the empty field %s: %s", field, lines[0])
		}
	}
}

func TestOpenAppendsToAnExistingLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	for range 2 {
		l, err := Open(path)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		l.Log(Event{Type: "connect"}) //nolint:errcheck
		l.Close()                     //nolint:errcheck
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(data), "\n"); got != 2 {
		t.Errorf("the log has %d lines, want 2", got)
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestWriteFailureIsReturnedAndRemembered(t *testing.T) {
	boom := errors.New("disk full")
	l := New(failingWriter{err: boom})
	if err := l.Log(Event{Type: "connect"}); !errors.Is(err, boom) {
		t.Errorf("Log error = %v, want %v", err, boom)
	}
	if !errors.Is(l.Err(), boom) {
		t.Errorf("Err() = %v, want %v", l.Err(), boom)
	}
}

func TestNilLoggerDiscards(t *testing.T) {
	var l *Logger
	if err := l.Log(Event{Type: "connect"}); err != nil {
		t.Errorf("Log on nil: %v", err)
	}
	if err := l.Err(); err != nil {
		t.Errorf("Err on nil: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Errorf("Close on nil: %v", err)
	}
}

func TestNewAcceptsAWriterThatDoesNotClose(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf)
	if err := l.Log(Event{Type: "connect", Outcome: "ok"}); err != nil {
		t.Fatalf("Log: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Errorf("Close on a writer that is not an io.Closer: %v", err)
	}
	if !strings.Contains(buf.String(), `"type":"connect"`) {
		t.Errorf("buffer = %q", buf.String())
	}
}
