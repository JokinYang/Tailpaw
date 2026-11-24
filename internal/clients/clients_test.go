package clients

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// newKey makes a public key. The store only ever needs the public half.
func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating a key: %v", err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	return key
}

func TestAddLookupRemove(t *testing.T) {
	s, err := Open("")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	k1, k2 := newKey(t), newKey(t)
	a, err := s.Add(k1, "laptop", "tunnel")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if a.Name != "laptop" || a.Via != "tunnel" || !strings.HasPrefix(a.PublicKey, "ssh-ed25519 ") {
		t.Errorf("Add returned %+v", a)
	}
	if a.Fingerprint != ssh.FingerprintSHA256(k1) {
		t.Errorf("fingerprint = %s", a.Fingerprint)
	}
	if _, err := s.Add(k2, "", "pairing"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	b, ok := s.Lookup(k2)
	if !ok {
		t.Fatalf("Lookup of the second key failed")
	}
	// An empty name is replaced by one derived from the key.
	if !strings.HasPrefix(b.Name, "client-") {
		t.Errorf("derived name = %q", b.Name)
	}
	if s.Count() != 2 || len(s.List()) != 2 {
		t.Errorf("Count = %d, List = %d; want 2", s.Count(), len(s.List()))
	}
	if s.Unpaired() {
		t.Error("Unpaired with two clients enrolled")
	}

	// Adding a known key again keeps its record and only brings the name
	// and the origin up to date.
	again, err := s.Add(k1, "laptop-2", "pairing")
	if err != nil {
		t.Fatalf("Add again: %v", err)
	}
	if again.Name != "laptop-2" || again.Via != "pairing" || !again.Created.Equal(a.Created) {
		t.Errorf("re-adding changed the record: %+v", again)
	}
	if s.Count() != 2 {
		t.Errorf("re-adding enrolled a duplicate; Count = %d", s.Count())
	}

	removed, ok, err := s.Remove(ssh.FingerprintSHA256(k1))
	if err != nil || !ok || removed.Name != "laptop-2" {
		t.Errorf("Remove = %+v, %v, %v", removed, ok, err)
	}
	if _, ok, err := s.Remove(ssh.FingerprintSHA256(k1)); ok || err != nil {
		t.Errorf("removing twice = %v, %v", ok, err)
	}
	if _, ok := s.Lookup(k1); ok {
		t.Error("removed key still found")
	}
	if byFP, ok := s.ByFingerprint(ssh.FingerprintSHA256(k2)); !ok || byFP.Name != b.Name {
		t.Errorf("ByFingerprint = %+v, %v", byFP, ok)
	}
}

func TestPersistAcrossOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clients.json")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	k := newKey(t)
	added, err := s.Add(k, "laptop", "tunnel")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}

	again, err := Open(path)
	if err != nil {
		t.Fatalf("reopening: %v", err)
	}
	got, ok := again.Lookup(k)
	if !ok || got.Name != "laptop" || !got.Created.Equal(added.Created) || got.PublicKey != added.PublicKey {
		t.Errorf("after reopening: %+v", got)
	}
	// No temporary file is left behind, and the file is private.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("the directory holds %d files, want just clients.json", len(entries))
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("file mode = %v, want 0600", info.Mode().Perm())
		}
	}
}

func TestRejectsUnknownFileVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clients.json")
	if err := os.WriteFile(path, []byte(`{"version":7,"clients":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Error("Open accepted a file with an unknown version")
	}
}

func TestEnrollment(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	s, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return now }
	k := newKey(t)

	// Nobody has paired yet: the first key through the tunnel may enroll.
	if !s.Unpaired() || !s.EnrollmentOpen() {
		t.Fatal("an empty store should be open for enrollment")
	}
	if s.PairingWindowOpen() {
		t.Error("no window was opened, yet one is reported open")
	}

	if _, err := s.Add(k, "laptop", "tunnel"); err != nil {
		t.Fatal(err)
	}
	if s.Unpaired() || s.EnrollmentOpen() {
		t.Error("a paired device should not enroll without a window")
	}

	code, expires := s.OpenPairing(10*time.Minute, 5*time.Minute)
	if len(code) != 6 || expires != now.Add(5*time.Minute) {
		t.Errorf("code = %q, expires = %v", code, expires)
	}
	if !s.PairingWindowOpen() || !s.EnrollmentOpen() {
		t.Error("the window should be open")
	}
	if st := s.PairingStatus(); !st.WindowOpen || st.AttemptsLeft != MaxPairingAttempts || !st.CodeAvailable {
		t.Errorf("PairingStatus = %+v", st)
	}
	if !s.CheckPairingCode(code) {
		t.Error("the right code was refused")
	}
	if s.CheckPairingCode(code) {
		t.Error("the code worked twice")
	}
	// The window outlives the used code.
	if !s.PairingWindowOpen() {
		t.Error("using the code closed the window")
	}

	now = now.Add(11 * time.Minute)
	if s.PairingWindowOpen() || s.EnrollmentOpen() {
		t.Error("the window is still open after it should have closed")
	}
}

func TestPairingCodeAttemptsAndExpiry(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	s, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return now }
	if _, err := s.Add(newKey(t), "laptop", "tunnel"); err != nil {
		t.Fatal(err)
	}

	code, _ := s.OpenPairing(time.Hour, 5*time.Minute)
	for i := 1; i < MaxPairingAttempts; i++ {
		if s.CheckPairingCode("wrong") {
			t.Fatalf("a wrong code was accepted on attempt %d", i)
		}
	}
	if st := s.PairingStatus(); st.AttemptsLeft != 1 {
		t.Errorf("after %d wrong guesses %d attempts are left, want 1", MaxPairingAttempts-1, st.AttemptsLeft)
	}
	// The last allowed attempt may still succeed.
	if !s.CheckPairingCode(code) {
		t.Error("the right code was refused on the last attempt")
	}

	// A fresh code is exhausted by wrong guesses alone.
	code, _ = s.OpenPairing(time.Hour, 5*time.Minute)
	for range MaxPairingAttempts {
		s.CheckPairingCode("nope") //nolint:errcheck
	}
	if s.CheckPairingCode(code) {
		t.Error("the code still works after too many wrong guesses")
	}

	// And it stops working when it expires, window or not.
	code, _ = s.OpenPairing(time.Hour, 5*time.Minute)
	now = now.Add(6 * time.Minute)
	if s.CheckPairingCode(code) {
		t.Error("an expired code was accepted")
	}
	if st := s.PairingStatus(); !st.WindowOpen || st.CodeAvailable {
		t.Errorf("PairingStatus = %+v, want the window open and the code gone", st)
	}
}

func TestClosePairing(t *testing.T) {
	s, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(newKey(t), "laptop", "tunnel"); err != nil {
		t.Fatal(err)
	}
	code, _ := s.OpenPairing(time.Hour, time.Hour)
	s.ClosePairing()
	if s.PairingWindowOpen() || s.EnrollmentOpen() || s.CheckPairingCode(code) {
		t.Error("something is still open after ClosePairing")
	}
}
