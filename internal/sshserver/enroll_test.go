package sshserver

import (
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"tailpaw/internal/audit"
	"tailpaw/internal/clients"
)

// subsystemRefusal opens the tailpaw subsystem on a session and returns
// what the device said on its stderr before ending it. A session that is
// not ended at once returns "".
func subsystemRefusal(t *testing.T, c *ssh.Client) string {
	t.Helper()
	sess, err := c.NewSession()
	if err != nil {
		t.Fatalf("opening a session: %v", err)
	}
	defer sess.Close() //nolint:errcheck // done with it
	if err := sess.RequestSubsystem(TailpawSubsystem); err != nil {
		t.Fatalf("requesting the subsystem: %v", err)
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	text, _ := io.ReadAll(stderr)
	return strings.TrimSpace(string(text))
}

// TestTunnelUnknownKeyNeedsApprovalOutsideTheFirstDay is the rule that
// keeps a pairing window from being a way back in. Reaching the device
// through a tunnel proves the pairing string, which is enough on the
// device's first day and never after: then an unknown key is enrolled only
// while a window is open, and only if the device approves it.
func TestTunnelUnknownKeyNeedsApprovalOutsideTheFirstDay(t *testing.T) {
	for _, origin := range []Origin{OriginTunnelWAN, OriginTunnelLAN} {
		t.Run(origin.String(), func(t *testing.T) {
			asked := 0
			approve := false
			ts := newTestServer(t, origin, func(o *Options) {
				o.ApproveEnroll = func(clients.EnrollRequest) bool {
					asked++
					return approve
				}
			})

			// The first day: nobody to ask, the first key is enrolled.
			first := newTestKey(t)
			mustRun(t, ts.mustDial(t, ssh.PublicKeys(first), "first"), script("echo ok", "echo ok"), "", nil)
			if asked != 0 || ts.store.Count() != 1 {
				t.Fatalf("the first key: asked %d times, %d clients", asked, ts.store.Count())
			}

			// Past the first day, with no window: not even a handshake.
			stranger := newTestKey(t)
			if _, err := ts.dial(t, ssh.PublicKeys(stranger), "mallory"); err == nil {
				t.Fatal("an unknown key authenticated with no pairing window open")
			}
			if asked != 0 {
				t.Errorf("the device was asked about a key with no window open")
			}

			// A window open, and the device saying no: the handshake gets
			// through, since the device has not decided yet, and the
			// session is then refused with the reason on stderr.
			ts.store.OpenPairing(time.Minute, time.Minute)
			if got := subsystemRefusal(t, ts.mustDial(t, ssh.PublicKeys(stranger), "mallory")); !strings.Contains(got, "refused this key") {
				t.Errorf("the refused session said %q", got)
			}
			if asked != 1 || ts.store.Count() != 1 {
				t.Errorf("a refused key: asked %d times, %d clients", asked, ts.store.Count())
			}
			if n := ts.countEvents(t, func(e audit.Event) bool { return e.Type == "enroll" && e.Outcome == "denied" }); n != 1 {
				t.Errorf("the refusal is recorded %d times, want 1", n)
			}

			// The same key, the device saying yes.
			approve = true
			mustRun(t, ts.mustDial(t, ssh.PublicKeys(stranger), "mallory"), script("echo ok", "echo ok"), "", nil)
			if asked != 2 || ts.store.Count() != 2 {
				t.Errorf("an approved key: asked %d times, %d clients", asked, ts.store.Count())
			}
			if c, ok := ts.store.Lookup(stranger.PublicKey()); !ok || c.Via != "tunnel" || c.Name != "mallory" {
				t.Errorf("the approved key = %+v, %v", c, ok)
			}
		})
	}
}

// TestTunnelUnknownKeyIsRefusedWithoutAnyoneToApprove is a server that has
// no one to ask: with a window open, an unknown key is refused rather than
// enrolled on the strength of the window alone.
func TestTunnelUnknownKeyIsRefusedWithoutAnyoneToApprove(t *testing.T) {
	ts := newTestServer(t, OriginTunnelWAN, nil)
	ts.enroll("laptop")
	ts.store.OpenPairing(time.Minute, time.Minute)
	if got := subsystemRefusal(t, ts.mustDial(t, ssh.PublicKeys(newTestKey(t)), "mallory")); !strings.Contains(got, "refused this key") {
		t.Errorf("the session said %q", got)
	}
	if ts.store.Count() != 1 {
		t.Errorf("Count = %d, want 1", ts.store.Count())
	}
}
