package sshserver

import (
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestClientClosingSessionChannelEndsCommand is a client that gives up on
// a command by closing its session, and keeps the connection: as a
// multiplexing client does. The command ends, and gives its slot back.
// Before the session asked, it ran on until it exited by itself, holding
// one of the few slots there are.
func TestClientClosingSessionChannelEndsCommand(t *testing.T) {
	ts := newTestServer(t, OriginLAN, nil)
	c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")

	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Start(holdCommand()); err != nil {
		t.Fatalf("starting the command: %v", err)
	}
	if !waitSlots(t, ts, 1, 10*time.Second) {
		t.Fatal("the command did not take its slot")
	}
	// Only the session is closed. The connection stays open, and is used
	// again below, to show that it was not what ended the command.
	sess.Close() //nolint:errcheck // the client is done with this session
	if !waitSlots(t, ts, 0, 15*time.Second) {
		t.Fatalf("the command outlived the session that asked for it; audit:\n%s", ts.audit)
	}
	// The connection was not what ended it: it is still good.
	res := mustRun(t, c, script("echo still-here", "echo still-here"), "", nil)
	if res.code != 0 {
		t.Errorf("a command on the connection that stayed: %+v", res)
	}
}

// TestSessionEndsWhenConnectionCloses is the other way a client goes away,
// and the plainer one: the whole connection closes.
func TestSessionEndsWhenConnectionCloses(t *testing.T) {
	ts := newTestServer(t, OriginLAN, nil)
	c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Start(holdCommand()); err != nil {
		t.Fatalf("starting the command: %v", err)
	}
	if !waitSlots(t, ts, 1, 10*time.Second) {
		t.Fatal("the command did not take its slot")
	}
	c.Close() //nolint:errcheck // the client is gone
	if !waitSlots(t, ts, 0, 15*time.Second) {
		t.Fatalf("the command outlived its connection; audit:\n%s", ts.audit)
	}
}

// TestCommandSeesEOFOnStdinAndRunsOn is a client that ends the command's
// input and waits for its output, as `ssh host cmd < file` does. That is
// not the client going away: the command runs on, and its output reaches
// the client.
func TestCommandSeesEOFOnStdinAndRunsOn(t *testing.T) {
	ts := newTestServer(t, OriginLAN, nil)
	c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out := newExpectBuffer()
	sess.Stdout = out
	if err := sess.Start(script(
		"ping -n 3 127.0.0.1 >nul& echo late",
		"sleep 3; echo late",
	)); err != nil {
		t.Fatalf("starting the command: %v", err)
	}
	// The client has no more input, well before the command has anything
	// to say: longer than one round of asking whether the client is there.
	stdin.Close() //nolint:errcheck // EOF
	if err := out.wait(2*gonePoll+3*time.Second, "late"); err != nil {
		t.Fatalf("the command did not run on after EOF on its input: %v (output %q)", err, out.String())
	}
	if err := sess.Wait(); err != nil {
		t.Errorf("the command ended with %v", err)
	}
}
