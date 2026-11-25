package sshserver

import (
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"tailpaw/internal/audit"
	"tailpaw/internal/shellrun"
)

// The tests in this file start a real shell on a real terminal and type at
// it, so they only run on request: TAILPAW_TEST_PTY=1. On Windows they need
// a desktop session, and everywhere they need a shell that behaves when
// nobody is looking at it.
//
// Run them with:
//
//	TAILPAW_TEST_PTY=1 go test ./internal/sshserver/ -run TestPty -count=1 -v

// sizeCommand is a command that prints the terminal's size as WIDTHxHEIGHT,
// in a form that does not depend on the system's language. cmd.exe has no
// such command of its own, so it asks the .NET console, which reads the
// size straight from the pseudoconsole; elsewhere stty reports rows first.
func sizeCommand() string {
	if runtime.GOOS == "windows" {
		return `powershell -NoProfile -Command "[Console]::WindowWidth.ToString() + 'x' + [Console]::WindowHeight"`
	}
	return `stty size | awk '{print $2 "x" $1}'`
}

// ticker is a program that prints a line four times a second until it is
// interrupted.
func ticker() string {
	if runtime.GOOS == "windows" {
		return `powershell -NoProfile -Command "while($true){ Write-Output 'tick'; Start-Sleep -Milliseconds 250 }"`
	}
	return `while true; do echo tick; sleep 0.25; done`
}

// counts returns how many times needle occurs in s.
func counts(s, needle string) int { return strings.Count(s, needle) }

// typeLine types a line on the terminal the way a client does: the text and
// a carriage return, which a terminal takes as Enter.
func (s *rawSession) typeLine(line string) {
	s.t.Helper()
	if _, err := s.ch.Write([]byte(line + "\r")); err != nil {
		s.t.Fatalf("typing %q: %v", line, err)
	}
}

// notify sends a channel request that expects no reply, as a client sends
// window-change and signal: only a failure to send is an error.
func (s *rawSession) notify(name string, payload []byte) {
	s.t.Helper()
	if _, err := s.ch.SendRequest(name, false, payload); err != nil {
		s.t.Fatalf("%s request: %v", name, err)
	}
}

// resize tells the session its terminal is now cols by rows.
func (s *rawSession) resize(cols, rows uint32) {
	s.notify("window-change", ssh.Marshal(struct{ Cols, Rows, Width, Height uint32 }{cols, rows, 0, 0}))
}

// signal sends the client's signal to the session.
func (s *rawSession) signal(sig string) {
	s.notify("signal", ssh.Marshal(struct{ Signal string }{sig}))
}

// shellMarker is what startShell has the shell print to show it is up.
const shellMarker = "tailpaw-shell-up"

// startShell opens a terminal of 24 rows by 80 columns on a new session and
// starts the shell on it.
//
// That the shell is up is learned by asking it, not by looking for its
// prompt: a prompt is whatever the user's configuration makes of it, and
// measured here, zsh with a theme draws an arrow where cmd.exe and
// PowerShell end theirs with ">". A login shell may also have a question
// of its own first, an update notice that wants an answer; the empty line
// sent before the command is that answer, or nothing at all to a shell
// that has no question.
func startShell(t *testing.T, c *ssh.Client) *rawSession {
	t.Helper()
	s := openSession(t, c)
	if !s.requestPty(80, 24) {
		t.Fatal("the terminal was refused")
	}
	if !s.shell() {
		t.Fatal("the shell request was refused")
	}
	// First output: the shell has started and has the terminal.
	if err := s.out.waitSome(30 * time.Second); err != nil {
		t.Fatalf("the shell drew nothing: %v", err)
	}
	time.Sleep(300 * time.Millisecond) // let a question of its own come out
	s.typeLine("")
	s.typeLine("echo " + shellMarker)
	if err := s.out.wait(30*time.Second, shellMarker); err != nil {
		t.Fatalf("the shell did not answer: %v", err)
	}
	return s
}

// sigintEnabled skips the test where a Ctrl-C through the terminal does not
// reach a program: on Windows, for now.
//
// The server turns the client's SIGINT into the byte a terminal takes as
// Ctrl-C, which is right everywhere and is what the terminal turns into the
// interrupt. On Windows the interrupt does not arrive, and the reason was
// measured down to one flag: winproc starts children with
// CREATE_NEW_PROCESS_GROUP, so that Kill reaches the whole tree, and that
// flag is defined to switch Ctrl-C off for the new group. The same child,
// with a handler installed, on the same pseudoconsole, is interrupted
// without the flag and is not with it. The fix belongs in winproc, which
// would have to send a real console control event; until then these tests
// are not run on Windows, rather than run and fail.
func sigintEnabled(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("a Ctrl-C through the terminal does not reach a program on Windows: winproc starts children in a new process group")
	}
}

// TestPtySIGINTStopsProgram checks that a SIGINT from the client reaches the
// foreground program through the terminal and stops it, so that the session
// ends with it.
func TestPtySIGINTStopsProgram(t *testing.T) {
	ptyEnabled(t)
	sigintEnabled(t)
	ts := newTestServer(t, OriginLAN, nil)
	c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")

	s := openSession(t, c)
	if !s.requestPty(80, 24) {
		t.Fatal("the terminal was refused")
	}
	if !s.exec(ticker()) {
		t.Fatal("the exec request was refused")
	}
	if err := s.out.wait(30*time.Second, "tick"); err != nil {
		t.Fatalf("the program did not start: %v", err)
	}
	// Let it get going, then interrupt it.
	time.Sleep(750 * time.Millisecond)
	s.signal("INT")
	started := time.Now()
	code := s.waitForExit(30 * time.Second)
	t.Logf("the program ended %v after the interrupt, with status %d", time.Since(started).Round(time.Millisecond), code)
	assertTicksStopped(t, s)
}

// TestPtyShellSIGINTReturnsToPrompt checks that an interrupt reaches a
// program the interactive shell is running, and that the shell itself is
// still there afterwards.
func TestPtyShellSIGINTReturnsToPrompt(t *testing.T) {
	ptyEnabled(t)
	sigintEnabled(t)
	ts := newTestServer(t, OriginLAN, nil)
	c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")

	s := startShell(t, c)
	s.typeLine(ticker())
	if err := s.out.wait(30*time.Second, "tick"); err != nil {
		t.Fatalf("the program did not start: %v", err)
	}
	time.Sleep(750 * time.Millisecond)
	s.signal("INT")
	// The shell comes back with a prompt, and takes another command.
	s.typeLine("echo after-interrupt")
	if err := s.out.wait(30*time.Second, "after-interrupt"); err != nil {
		t.Fatalf("the shell did not come back after the interrupt: %v", err)
	}
	assertTicksStopped(t, s)
	s.typeLine("exit 3")
	if code := s.waitForExit(60 * time.Second); code != 3 {
		t.Errorf("exit = %d, want 3; output %q", code, s.out.String())
	}
}

// assertTicksStopped checks that the ticker has stopped: no more ticks come
// in the next second.
func assertTicksStopped(t *testing.T, s *rawSession) {
	t.Helper()
	before := counts(s.out.String(), "tick")
	time.Sleep(1 * time.Second)
	if after := counts(s.out.String(), "tick"); after != before {
		t.Errorf("the program kept running after SIGINT: %d ticks, then %d", before, after)
	}
}

// TestPtyShellResize starts a shell on a terminal, asks its size, resizes
// the terminal from the client, and asks again.
func TestPtyShellResize(t *testing.T) {
	ptyEnabled(t)
	ts := newTestServer(t, OriginLAN, nil)
	c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")

	s := startShell(t, c)
	s.typeLine(sizeCommand())
	if err := s.out.wait(30*time.Second, "80x24"); err != nil {
		t.Errorf("size at 24x80: %v", err)
	}

	// The client's window grows to 40 rows by 120 columns, and the shell
	// picks the new size up when it next asks.
	s.resize(120, 40)
	time.Sleep(200 * time.Millisecond)
	s.typeLine(sizeCommand())
	if err := s.out.wait(30*time.Second, "120x40"); err != nil {
		t.Errorf("size after resize to 40x120: %v", err)
	}

	s.typeLine("exit 7")
	if code := s.waitForExit(60 * time.Second); code != 7 {
		t.Errorf("exit = %d, want 7; output %q", code, s.out.String())
	}
	if n := ts.countEvents(t, func(e audit.Event) bool {
		return e.Type == "session" && e.Detail == "shell (pty)" && e.Client == "laptop"
	}); n != 1 {
		t.Errorf("shell sessions recorded = %d, want 1:\n%s", n, ts.audit)
	}
}

// TestPtyCommandRunsOnTerminal runs a command on a terminal and checks that
// the terminal's size, as asked for by the client, reaches the command.
func TestPtyCommandRunsOnTerminal(t *testing.T) {
	ptyEnabled(t)
	ts := newTestServer(t, OriginLAN, nil)
	c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")

	s := openSession(t, c)
	if !s.requestPty(80, 24) {
		t.Fatal("the terminal was refused")
	}
	if !s.exec(sizeCommand()) {
		t.Fatal("the exec request was refused")
	}
	if code := s.waitForExit(60 * time.Second); code != 0 {
		t.Errorf("exit = %d, want 0; output %q", code, s.out.String())
	}
	if err := s.out.wait(10*time.Second, "80x24"); err != nil {
		t.Errorf("size of the command's terminal: %v", err)
	}
}

// TestPtyInteractiveShellIsTheDefaultShell checks that a session with a
// terminal and no command runs the configured shell itself, and that it
// does for each shell there is.
//
// The shell is ended by closing the session rather than by typing exit,
// because an interactive shell loads the user's profile, and a profile can
// leave something running that keeps the shell from exiting: on this
// machine PowerShell 7's profile starts a background job that does.
func TestPtyInteractiveShellIsTheDefaultShell(t *testing.T) {
	ptyEnabled(t)
	for _, sh := range shellrun.Available() {
		t.Run(string(sh.Shell), func(t *testing.T) {
			ts := newTestServer(t, OriginLAN, func(o *Options) { o.DefaultShell = sh.Shell })
			c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")
			s := startShell(t, c)
			// Every shell answers this the same way.
			s.typeLine("echo shell-ok")
			if err := s.out.wait(30*time.Second, "shell-ok"); err != nil {
				t.Errorf("%s: the shell did not run a command: %v", sh.Shell, err)
			}
			if !waitSlots(t, ts, 1, 10*time.Second) {
				t.Fatalf("%s: the shell did not take its slot", sh.Shell)
			}
			s.ch.Close()
			if !waitSlots(t, ts, 0, 15*time.Second) {
				t.Fatalf("%s: the shell outlived its session; audit:\n%s", sh.Shell, ts.audit)
			}
		})
	}
}

// TestPtyClientClosingChannelEndsShell checks that a client that closes the
// session channel, without closing the connection, ends the shell: the
// terminal is the one kind of session that learns of it.
func TestPtyClientClosingChannelEndsShell(t *testing.T) {
	ptyEnabled(t)
	ts := newTestServer(t, OriginLAN, nil)
	c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")

	s := startShell(t, c)
	if !waitSlots(t, ts, 1, 10*time.Second) {
		t.Fatal("the shell did not take its slot")
	}
	s.ch.Close()
	if !waitSlots(t, ts, 0, 15*time.Second) {
		t.Fatalf("the shell outlived its session channel; audit:\n%s", ts.audit)
	}
	// The connection is still good for another session.
	if res := mustRun(t, c, script("echo still-here", "echo still-here"), "", nil); res.code != 0 {
		t.Errorf("a session after the shell ended = %+v", res)
	}
}
