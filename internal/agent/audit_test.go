package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"tailpaw/internal/audit"
	"tailpaw/internal/protocol"
)

// auditedCommand is how much of a command the audit trail carries, as
// the SSH server records it.
const auditedCommand = 2048

// eventsOnRecord reads the agent's audit trail.
func eventsOnRecord(t *testing.T, a *Agent) []audit.Event {
	t.Helper()
	f, err := os.Open(filepath.Join(a.cfg.DataDir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // reading
	var events []audit.Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var ev audit.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("a line of the audit trail: %v: %s", err, sc.Text())
		}
		events = append(events, ev)
	}
	return events
}

// noopCommand is a command the device's shell can run that does nothing,
// with whatever follows it on the line.
func noopCommand() string {
	if runtime.GOOS == "windows" {
		return "rem"
	}
	return ":"
}

// TestCommandsAreOnRecord is the audit trail's account of what ran. A
// command started through the tailpaw subsystem, which is how exec, start
// and the MCP tools run them, is on record like the exec of a plain ssh
// session: under the client's name, with the command, and with the task
// it became. So is one that did not start, with why. Without this the
// trail said only that a subsystem session took place.
func TestCommandsAreOnRecord(t *testing.T) {
	a := startAgent(t, nil)
	conn, closeConn := dial(t, a, ssh.PublicKeys(enroll(t, a, "laptop")), "alice")
	defer closeConn()

	started := rpc[protocol.TaskStartRequest, protocol.TaskStartResult](t, conn, protocol.MethodTaskStart,
		protocol.TaskStartRequest{Command: "echo on-record", Shell: cmdShell(), WaitS: 10})
	opened := rpc[protocol.PtyOpenRequest, protocol.TaskStartResult](t, conn, protocol.MethodPtyOpen,
		protocol.PtyOpenRequest{Command: "echo on-tty-record", Shell: cmdShell(), Cols: 100, Rows: 30})
	// One that does not start: there is no such shell.
	var res json.RawMessage
	err := conn.Call(context.Background(), protocol.MethodTaskStart,
		protocol.TaskStartRequest{Command: "echo not-started", Shell: "no-such-shell"}, &res)
	if err == nil {
		t.Fatal("a request for a shell that does not exist was accepted")
	}
	// A long one: on record to its first 2 KiB, as a session's is.
	long := noopCommand() + " " + strings.Repeat("x", 3*auditedCommand)
	rpc[protocol.TaskStartRequest, protocol.TaskStartResult](t, conn, protocol.MethodTaskStart,
		protocol.TaskStartRequest{Command: long, Shell: cmdShell(), WaitS: 10})

	onRecord := func(keep func(audit.Event) bool) []audit.Event {
		var found []audit.Event
		for _, ev := range eventsOnRecord(t, a) {
			if keep(ev) {
				found = append(found, ev)
			}
		}
		return found
	}
	tasks := func() []audit.Event {
		return onRecord(func(e audit.Event) bool { return e.Type == "task" })
	}
	one := func(name string, keep func(audit.Event) bool) audit.Event {
		t.Helper()
		found := onRecord(func(e audit.Event) bool { return e.Type == "task" && keep(e) })
		if len(found) != 1 {
			t.Fatalf("%s: %d records, want 1:\n%+v", name, len(found), tasks())
		}
		return found[0]
	}

	// The command and who ran it. The record is written by the time the
	// answer comes back: pty.open answers at once, and its record is there.
	ran := one("the task", func(e audit.Event) bool { return e.Task == started.Task.ID })
	if ran.Outcome != "ok" || ran.Detail != "exec echo on-record" || ran.Client != "laptop" || ran.User != "alice" ||
		ran.Remote == "" || ran.Origin != "lan" || ran.Time.IsZero() {
		t.Errorf("the record of the task: %+v", ran)
	}
	onTTY := one("the terminal", func(e audit.Event) bool { return e.Task == opened.Task.ID })
	if onTTY.Outcome != "ok" || onTTY.Detail != "exec echo on-tty-record (pty)" || onTTY.Client != "laptop" {
		t.Errorf("the record of the terminal: %+v", onTTY)
	}
	notStarted := one("the one that did not start", func(e audit.Event) bool { return e.Outcome == "failed" })
	if notStarted.Detail != "exec echo not-started: "+err.Error() || notStarted.Task != "" || notStarted.Client != "laptop" {
		t.Errorf("the record of the command that did not start: %+v; the error was %q", notStarted, err)
	}
	cut := one("the long command", func(e audit.Event) bool { return e.Task != "" && e.Task != started.Task.ID && e.Task != opened.Task.ID })
	if want := "exec " + long[:auditedCommand] + "…"; cut.Detail != want {
		t.Errorf("a long command is on record as %d bytes, want %d", len(cut.Detail), len(want))
	}
	if n := len(tasks()); n != 4 {
		t.Errorf("%d records of commands, want 4", n)
	}

	// A terminal that is the shell and no command is on record as that,
	// the way a session's is.
	shelled := rpc[protocol.PtyOpenRequest, protocol.TaskStartResult](t, conn, protocol.MethodPtyOpen,
		protocol.PtyOpenRequest{Shell: cmdShell(), Cols: 80, Rows: 24})
	asShell := one("the shell", func(e audit.Event) bool { return e.Task == shelled.Task.ID })
	if asShell.Detail != "shell (pty)" || asShell.Outcome != "ok" || asShell.Client != "laptop" {
		t.Errorf("the record of a terminal that is a shell: %+v", asShell)
	}
	rpc[protocol.TaskKillRequest, protocol.TaskInfo](t, conn, protocol.MethodPtyClose, protocol.TaskKillRequest{ID: shelled.Task.ID})

	// On record as it starts, not once a call which waits for it comes
	// back: this call waits half a minute for a program that runs for a
	// minute, and the command is in the trail long before the answer.
	sleeper := cmd("ping -n 60 127.0.0.1 >nul", "sleep 60")
	answered := make(chan error, 1)
	go func() {
		var res json.RawMessage
		answered <- conn.Call(context.Background(), protocol.MethodTaskStart,
			protocol.TaskStartRequest{Command: sleeper, Shell: cmdShell(), WaitS: 30}, &res)
	}()
	running := func() []audit.Event {
		return onRecord(func(e audit.Event) bool {
			return e.Type == "task" && e.Task != "" && strings.HasPrefix(e.Detail, "exec "+sleeper)
		})
	}
	deadline := time.Now().Add(10 * time.Second)
	for len(running()) == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	select {
	case <-answered:
		t.Fatal("the call came back before its wait was up")
	default:
	}
	if found := running(); len(found) != 1 {
		t.Fatalf("while the call is still waiting, the command is on %d records, want 1", len(found))
	}
	rpc[protocol.TaskKillRequest, protocol.TaskInfo](t, conn, protocol.MethodTaskKill, protocol.TaskKillRequest{ID: running()[0].Task})
	if err := <-answered; err != nil {
		t.Errorf("the call ended with %v; want it to answer once the task is killed", err)
	}
	if n := len(tasks()); n != 6 {
		t.Errorf("%d records of commands at the end, want 6", n)
	}
}
