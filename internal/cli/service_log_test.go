package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestServiceLog is the log of an agent the service manager starts, which
// has no terminal to print to. Each line carries the time; a second start
// goes on in the same file; and one that has grown too big is put aside.
func TestServiceLog(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "not", "made", "yet")
	logf, closeLog := serviceLog(dir)
	logf("agent %s: %s", "bench-01", "started")
	closeLog()
	path := filepath.Join(dir, serviceLogFile)
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the service log: %v", err)
	}
	stamp, text, ok := strings.Cut(string(first), " ")
	if !ok || text != "agent bench-01: started\n" {
		t.Fatalf("the log holds %q", first)
	}
	if when, err := time.Parse(time.RFC3339, stamp); err != nil || time.Since(when) > time.Minute {
		t.Errorf("the line begins with %q, want the time it was written", stamp)
	}

	logf, closeLog = serviceLog(dir)
	logf("second start")
	closeLog()
	if again, _ := os.ReadFile(path); !bytes.HasPrefix(again, first) || !strings.HasSuffix(string(again), " second start\n") {
		t.Errorf("a second start does not go on where the first ended:\n%s", again)
	}

	// Grown too big: put aside, and started anew.
	big := bytes.Repeat([]byte("x"), serviceLogRotate)
	if err := os.WriteFile(path, big, 0o600); err != nil {
		t.Fatal(err)
	}
	logf, closeLog = serviceLog(dir)
	logf("third start")
	closeLog()
	if put, _ := os.ReadFile(path + ".1"); !bytes.Equal(put, big) {
		t.Errorf("the log that had grown was not put aside as it was: %d bytes, want %d", len(put), len(big))
	}
	if now, _ := os.ReadFile(path); !strings.HasSuffix(string(now), " third start\n") || len(now) > 80 {
		t.Errorf("the log after the rotation = %q, want the new start alone", now)
	}

	// Where nothing can be written, logging keeps quiet and ends.
	logf, closeLog = serviceLog(filepath.Join(dir, serviceLogFile)) // a file, where a directory is needed
	logf("nothing to be done")
	closeLog()
}

// TestServiceWriter is what the service's stdout and stderr are: a line
// written to either is a line of its log.
func TestServiceWriter(t *testing.T) {
	var lines []string
	w := serviceWriter{logf: func(format string, args ...any) {
		if format != "%s" {
			t.Errorf("logged as %q %v", format, args)
		}
		lines = append(lines, args[0].(string))
	}}
	for _, s := range []string{"tailpaw: the port is taken\n", "no line end"} {
		if n, err := w.Write([]byte(s)); n != len(s) || err != nil {
			t.Errorf("Write(%q) = %d, %v", s, n, err)
		}
	}
	if len(lines) != 2 || lines[0] != "tailpaw: the port is taken" || lines[1] != "no line end" {
		t.Errorf("logged %q", lines)
	}
}

// TestServiceAgentTellsTheManagerWhatIsTrue: the manager is told the
// service runs once the agent serves, and not before, so that nothing that
// dies on its first listener is ever listed as running. It is told only a
// number when the agent cannot start or ends badly, and a service has no
// terminal to print the reason to, so the reason is in agent.log. An agent
// that ends because the manager asked it to has ended cleanly, and nothing
// in the log blames it.
func TestServiceAgentTellsTheManagerWhatIsTrue(t *testing.T) {
	h := newHarness(t, nil)
	st := &state{opts: h.options(nil, nil, nil)}
	// The tunnel reports from goroutines of its own: one writer at a time.
	var mu sync.Mutex
	var lines []string
	var readies int
	logf := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	ready := func() {
		mu.Lock()
		defer mu.Unlock()
		readies++
	}
	said := func(word string) []string {
		mu.Lock()
		defer mu.Unlock()
		var found []string
		for _, line := range lines {
			if strings.Contains(line, word) {
				found = append(found, line)
			}
		}
		return found
	}
	toldItRuns := func() int {
		mu.Lock()
		defer mu.Unlock()
		return readies
	}
	run := func(ctx context.Context, opts runOptions) error {
		return st.serviceAgent(ctx, func() (string, runOptions, error) { return h.agentDir, opts, nil }, true, logf, ready)
	}

	// Could not be set up: said in the log, and still an error for the
	// manager.
	refused := errors.New("nothing could reach this device")
	err := st.serviceAgent(context.Background(), func() (string, runOptions, error) { return "", runOptions{}, refused }, false, logf, ready)
	if !errors.Is(err, refused) {
		t.Errorf("the setup's error was not given to the manager: %v", err)
	}
	if why := said("could not start"); len(why) != 1 || !strings.Contains(why[0], "nothing could reach this device") {
		t.Errorf("the log does not say why it could not start: %q", why)
	}
	if toldItRuns() != 0 {
		t.Errorf("the manager was told the service runs %d time(s) for an agent that could not be set up", toldItRuns())
	}

	// On the loopback interface only, with nothing that leaves this
	// machine, as a test's agent runs.
	opts := defaultRunOptions()
	opts.Name, opts.Bind, opts.SSHPort = "bench-service", "127.0.0.1", 0
	opts.RelayPort, opts.DiscoverPort, opts.WAN = -1, 0, false

	// Set up, then brought down by the first listener: said too, and the
	// manager is not told the service runs.
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close() //nolint:errcheck // done with it
	opts.SSHPort = taken.Addr().(*net.TCPAddr).Port
	if err := run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "listening for SSH") {
		t.Fatalf("an agent whose port is taken ended with %v, want the listening error", err)
	}
	if why := said("ended badly"); len(why) != 1 || !strings.Contains(why[0], "listening for SSH") {
		t.Errorf("the log does not say how it ended: %q", why)
	}
	if toldItRuns() != 0 {
		t.Errorf("the manager was told the service runs %d time(s) for an agent that died on its first listener", toldItRuns())
	}

	// Served until asked to stop, as the service manager has it: the
	// manager is told once, and then the agent ends cleanly.
	opts.SSHPort = 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- run(ctx, opts) }()
	deadline := time.Now().Add(20 * time.Second)
	for up := false; ; time.Sleep(50 * time.Millisecond) {
		if _, up = agentRunning(ctx, h.agentDir); up {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the agent did not come up in 20 seconds")
		}
	}
	if n := toldItRuns(); n != 1 {
		t.Errorf("the agent is up, and the manager was told the service runs %d time(s), want once", n)
	}
	if serving := said("bench-service: serving"); len(serving) != 1 || !strings.Contains(serving[0], h.agentDir) {
		t.Errorf("the log does not say the agent is serving and where its data is: %q", serving)
	}
	cancel()
	select {
	case err := <-ended:
		if err != nil {
			t.Errorf("an agent asked to stop ended with %v, want cleanly", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the agent did not end within 30 seconds of being asked")
	}
	if n := len(said("could not start")) + len(said("ended badly")); n != 2 {
		t.Errorf("the log blames the agent that stopped cleanly: %d lines of blame, want the 2 from before", n)
	}
}
