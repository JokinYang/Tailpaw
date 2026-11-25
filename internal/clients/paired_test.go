package clients

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestStaysPairedAfterRevokingEveryone is what keeps revocation worth
// anything on a device with one client. A revoked client still holds the
// pairing string, so it can still reach the device through a tunnel; if
// removing it took the device back to "nobody has paired", it would be
// enrolled again on the spot. Only Reset starts over.
func TestStaysPairedAfterRevokingEveryone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clients.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC) }
	if !s.Unpaired() || !s.EnrollmentOpen() {
		t.Fatal("a new device is not on its first day")
	}
	k := newKey(t)
	if _, err := s.Add(k, "laptop", "pairing"); err != nil {
		t.Fatal(err)
	}
	if s.Unpaired() || s.EnrollmentOpen() {
		t.Fatal("after an enrollment the device still enrolls unknown keys")
	}
	if _, ok, err := s.Remove(ssh.FingerprintSHA256(k)); err != nil || !ok {
		t.Fatalf("Remove = %v, %v", ok, err)
	}
	if s.Count() != 0 {
		t.Errorf("Count = %d", s.Count())
	}
	if s.Unpaired() || s.EnrollmentOpen() {
		t.Error("revoking the only client took the device back to its first day")
	}

	// And that survives a restart, from a file that says so, and from one
	// written before it did.
	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.Unpaired() || again.EnrollmentOpen() {
		t.Error("after a restart the device enrolls unknown keys again")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"paired": true`) {
		t.Errorf("the file does not record that the device was paired:\n%s", data)
	}
	legacy := filepath.Join(t.TempDir(), "clients.json")
	if err := os.WriteFile(legacy, []byte(`{"version":1,"clients":[{"name":"old","public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKZx4hJmLhbXYcXNlVFGKGKEAOXg5s4r1BFuJbnAgGZ1 x","fingerprint":"SHA256:x","created":"2026-11-25T12:00:00Z","via":"tunnel"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	old, err := Open(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if old.Unpaired() {
		t.Error("a file from before the flag, holding a client, reads as never paired")
	}
	if err := old.Reset(); err != nil {
		t.Fatal(err)
	}
	if !old.Unpaired() || !old.EnrollmentOpen() || old.Count() != 0 {
		t.Error("after Reset the device is not on its first day")
	}
	reopened, err := Open(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if !reopened.Unpaired() {
		t.Error("Reset did not survive a restart")
	}
}
