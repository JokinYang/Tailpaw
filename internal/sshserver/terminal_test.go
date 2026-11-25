package sshserver

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"tailpaw/internal/audit"
	_ "tailpaw/internal/testenv" // the shells tests start leave the user's own alone
)

// expectBuffer collects what a session writes and waits for text to turn
// up in it. A terminal redraws as it goes, so a test reads until a piece of
// text has appeared rather than until the session ends.
type expectBuffer struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	seen chan struct{} // one token per Write, for whoever is waiting
}

func newExpectBuffer() *expectBuffer { return &expectBuffer{seen: make(chan struct{}, 1)} }

func (b *expectBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	b.buf.Write(p)
	b.mu.Unlock()
	select {
	case b.seen <- struct{}{}:
	default:
	}
	return len(p), nil
}

func (b *expectBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// wait returns once every needle is in what has been written, or an error
// once the timeout has passed.
func (b *expectBuffer) wait(timeout time.Duration, needles ...string) error {
	deadline := time.Now().Add(timeout)
	for {
		s := b.String()
		found := true
		for _, n := range needles {
			if !strings.Contains(s, n) {
				found = false
			}
		}
		if found {
			return nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("timed out waiting for %q in %q", needles, s)
		}
		select {
		case <-b.seen:
		case <-time.After(min(remaining, 50*time.Millisecond)):
		}
	}
}

// waitSome returns once anything at all has been written, or an error once
// the timeout has passed. It is for a program whose first output is not
// known, a shell whose prompt is the user's own.
func (b *expectBuffer) waitSome(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for b.String() == "" {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return errors.New("timed out waiting for any output")
		}
		select {
		case <-b.seen:
		case <-time.After(min(remaining, 50*time.Millisecond)):
		}
	}
	return nil
}

// ptyEnabled skips the test unless the interactive tests were asked for.
// They start a real shell on a real terminal, which on Windows needs a
// desktop session, and everywhere a shell that works unattended.
func ptyEnabled(t *testing.T) {
	t.Helper()
	if os.Getenv("TAILPAW_TEST_PTY") != "1" {
		t.Skip("set TAILPAW_TEST_PTY=1: starts a real shell on a terminal")
	}
}

// rawSession drives one session channel by hand, so that the terminal
// request, the streams and the exit status can all be observed however the
// server ends the session.
type rawSession struct {
	t    *testing.T
	ch   ssh.Channel
	reqs <-chan *ssh.Request
	out  *expectBuffer
}

// openSession opens a session channel on c and collects its output.
func openSession(t *testing.T, c *ssh.Client) *rawSession {
	t.Helper()
	ch, reqs, err := c.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("opening a session channel: %v", err)
	}
	t.Cleanup(func() { ch.Close() })
	s := &rawSession{t: t, ch: ch, reqs: reqs, out: newExpectBuffer()}
	go io.Copy(s.out, ch) //nolint:errcheck
	return s
}

// requestPty asks for a terminal of the given size and reports whether the
// server accepted it. The request is sent as RFC 4254 section 6.2 lays it
// out: the terminal modes string is empty, so the defaults are kept.
func (s *rawSession) requestPty(cols, rows uint32) bool {
	s.t.Helper()
	ok, err := s.ch.SendRequest("pty-req", true, ssh.Marshal(struct {
		Term     string
		Cols     uint32
		Rows     uint32
		Width    uint32
		Height   uint32
		ModesStr string
	}{"xterm-256color", cols, rows, 0, 0, ""}))
	if err != nil {
		s.t.Fatalf("pty-req: %v", err)
	}
	return ok
}

// request sends a channel request and reports whether it was accepted.
func (s *rawSession) request(name string, payload []byte) bool {
	s.t.Helper()
	ok, err := s.ch.SendRequest(name, true, payload)
	if err != nil {
		s.t.Fatalf("%s request: %v", name, err)
	}
	return ok
}

// shell asks for the session's shell.
func (s *rawSession) shell() bool {
	return s.request("shell", nil)
}

// exec asks to run cmd on the session.
func (s *rawSession) exec(cmd string) bool {
	return s.request("exec", ssh.Marshal(struct{ Command string }{cmd}))
}

// waitForExit answers requests until the exit status arrives, and returns
// it, or -1 if the channel closed without one.
func (s *rawSession) waitForExit(timeout time.Duration) int {
	s.t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case req, ok := <-s.reqs:
			if !ok {
				return -1
			}
			if req.Type == "exit-status" {
				var msg struct{ Status uint32 }
				if err := ssh.Unmarshal(req.Payload, &msg); err == nil {
					// The status has arrived; the channel closes after it.
					go ssh.DiscardRequests(s.reqs)
					return int(msg.Status)
				}
			}
			if req.WantReply {
				req.Reply(true, nil) //nolint:errcheck
			}
		case <-deadline:
			s.t.Fatalf("no exit status within %v; output %q", timeout, s.out.String())
		}
	}
}

// TestPtyRefusedForPairingCode checks that a pairing code buys no terminal.
func TestPtyRefusedForPairingCode(t *testing.T) {
	ts := newTestServer(t, OriginLAN, nil)
	code, _ := ts.store.OpenPairing(10*time.Minute, 5*time.Minute)
	c := ts.mustDial(t, codeAuth(t, code), "new-laptop")
	if openSession(t, c).requestPty(80, 24) {
		t.Error("a pairing-code session was given a terminal")
	}
}

// TestPtyAcceptedForEnrolledKey checks that an enrolled key gets a terminal.
func TestPtyAcceptedForEnrolledKey(t *testing.T) {
	ts := newTestServer(t, OriginLAN, nil)
	c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")
	if !openSession(t, c).requestPty(80, 24) {
		t.Error("an enrolled key was refused a terminal")
	}
}

// TestPtyForFirstTunnelKeyEnrollsOnUse checks that a key the tunnel admits
// provisionally gets a terminal, and that the key is enrolled by the session
// that uses the terminal rather than by the request for one: a client that
// asks for a terminal and never opens a session leaves no key behind.
func TestPtyForFirstTunnelKeyEnrollsOnUse(t *testing.T) {
	for _, origin := range []Origin{OriginTunnelWAN, OriginTunnelLAN} {
		t.Run(origin.String(), func(t *testing.T) {
			ts := newTestServer(t, origin, nil)
			key := newTestKey(t)
			c := ts.mustDial(t, ssh.PublicKeys(key), "laptop")
			s := openSession(t, c)
			if !s.requestPty(80, 24) {
				t.Fatal("a first-time tunnel key was refused a terminal")
			}
			if ts.store.Count() != 0 {
				t.Fatalf("a terminal nobody used enrolled a key; Count = %d", ts.store.Count())
			}
			// A command on the terminal enrolls the key, as a command
			// without one would have. It prints a line and exits 0, the
			// way the command that proves the terminal works does.
			if !s.exec(script("echo enrolled-pty& exit 0", "echo enrolled-pty; exit 0")) {
				t.Fatal("the exec request was refused")
			}
			if code := s.waitForExit(60 * time.Second); code != 0 {
				t.Errorf("exit = %d, want 0; output %q", code, s.out.String())
			}
			if err := s.out.wait(5*time.Second, "enrolled-pty"); err != nil {
				t.Errorf("the command's output: %v", err)
			}
			if got, ok := ts.store.Lookup(key.PublicKey()); !ok || got.Name != "laptop" || got.Via != "tunnel" {
				t.Errorf("after the terminal session: %+v, %v", got, ok)
			}
			if n := ts.countEvents(t, func(e audit.Event) bool {
				return e.Type == "enroll" && e.Client == "laptop" && e.Origin == origin.String()
			}); n != 1 {
				t.Errorf("enrollment recorded %d times, want 1:\n%s", n, ts.audit)
			}
		})
	}
}

// holdCommand is a command that keeps a session busy until it is ended:
// it runs for a while and prints nothing. ping rather than timeout or
// sleep on Windows because it needs no stdin and exists everywhere.
func holdCommand() string {
	return script("ping -n 60 127.0.0.1 >nul", "sleep 60")
}

// TestSessionCap checks that a session over MaxSessions ends at once with
// exit code 126 and a line saying why, while the session under the cap runs,
// and that room is found again once it has ended. Command sessions and
// terminal sessions are counted together.
func TestSessionCap(t *testing.T) {
	ts := newTestServer(t, OriginLAN, func(o *Options) { o.MaxSessions = 1 })
	key := ts.enroll("laptop")

	// The holder is a command session on a connection of its own, so
	// that ending the connection ends it, which is how a client going
	// away reaches a command: a session channel closed on its own is
	// not told apart from a client that merely sent EOF.
	holderConn := ts.mustDial(t, ssh.PublicKeys(key), "alice")
	holder, err := holderConn.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := holder.Start(holdCommand()); err != nil {
		t.Fatalf("starting the holder: %v", err)
	}
	if !waitSlots(t, ts, 1, 10*time.Second) {
		t.Fatal("the holder did not take its slot")
	}
	c := ts.mustDial(t, ssh.PublicKeys(key), "alice")

	// A command session finds no room, and says so.
	res := mustRun(t, c, script("echo second", "echo second"), "", nil)
	if res.code != exitTooLong || !strings.Contains(res.stderr, "too many sessions") {
		t.Errorf("session over the cap = %+v, want exit %d and an explanation", res, exitTooLong)
	}
	if strings.Contains(res.stdout, "second") {
		t.Errorf("the session over the cap ran anyway: %q", res.stdout)
	}
	if n := ts.countEvents(t, func(e audit.Event) bool {
		return e.Type == "session" && e.Outcome == "denied" && strings.Contains(e.Detail, "too many sessions")
	}); n != 1 {
		t.Errorf("sessions refused for the cap recorded = %d, want 1:\n%s", n, ts.audit)
	}

	// A terminal session is counted the same way. The terminal itself is
	// granted, since the key is enrolled; the session that would run on
	// it is not.
	s := openSession(t, c)
	if !s.requestPty(80, 24) {
		t.Fatal("the terminal was refused; the cap is checked later")
	}
	if !s.exec(script("echo third", "echo third")) {
		t.Fatal("the exec request was refused")
	}
	if code := s.waitForExit(30 * time.Second); code != exitTooLong {
		t.Errorf("terminal session over the cap: exit %d, want %d; output %q", code, exitTooLong, s.out.String())
	}
	if n := ts.countEvents(t, func(e audit.Event) bool {
		return e.Type == "session" && e.Outcome == "denied" && strings.Contains(e.Detail, "too many sessions")
	}); n != 2 {
		t.Errorf("sessions refused for the cap recorded = %d, want 2 (a command and a terminal):\n%s", n, ts.audit)
	}

	// Once the holder's client is gone, the slot is given back and a
	// session fits again.
	holderConn.Close()
	if !waitSlots(t, ts, 0, 15*time.Second) {
		t.Fatalf("the slot was not given back; audit:\n%s", ts.audit)
	}
	res = mustRun(t, c, script("echo fourth", "echo fourth"), "", nil)
	if res.code != 0 || norm(res.stdout) != "fourth" {
		t.Errorf("a session after the holder ended = %+v, want exit 0 and fourth", res)
	}
}

// waitSlots waits until the server reports n ordinary sessions running.
func waitSlots(t *testing.T, ts *testServer, n int, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		ts.srv.slots.mu.Lock()
		running := ts.srv.slots.running
		ts.srv.slots.mu.Unlock()
		if running == n {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestTerminalCommandExitStatus checks that a command on a terminal ends
// with the command's own exit status, and that the session is recorded the
// way a command without a terminal is. It needs no desktop: the terminal
// is the server's own, a pseudoconsole on Windows and a pty elsewhere.
func TestTerminalCommandExitStatus(t *testing.T) {
	ts := newTestServer(t, OriginLAN, nil)
	c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")

	s := openSession(t, c)
	if !s.requestPty(80, 24) {
		t.Fatal("the terminal was refused")
	}
	if !s.exec(script("echo pty-line& exit 3", "echo pty-line; exit 3")) {
		t.Fatal("the exec request was refused")
	}
	if code := s.waitForExit(60 * time.Second); code != 3 {
		t.Errorf("exit = %d, want 3; output %q", code, s.out.String())
	}
	if err := s.out.wait(5*time.Second, "pty-line"); err != nil {
		t.Errorf("the command's output: %v", err)
	}
	// The audit trail is that of a command without a terminal, down to
	// its shape: one event names what ran, the next records how it ended.
	if n := ts.countEvents(t, func(e audit.Event) bool {
		return e.Type == "session" && strings.HasPrefix(e.Detail, "exec echo pty-line") &&
			strings.HasSuffix(e.Detail, "(pty)") && e.Client == "laptop"
	}); n != 1 {
		t.Errorf("audit records naming the terminal session = %d, want 1:\n%s", n, ts.audit)
	}
	if n := ts.countEvents(t, func(e audit.Event) bool {
		return e.Type == "session" && e.Outcome == "ok" && e.ExitCode != nil && *e.ExitCode == 3 && e.Client == "laptop"
	}); n != 1 {
		t.Errorf("terminal sessions recorded as ending with exit 3 = %d, want 1:\n%s", n, ts.audit)
	}
}
