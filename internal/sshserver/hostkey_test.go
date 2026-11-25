package sshserver

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TestHostKeyIsStableAcrossLoads checks that the host key survives a
// restart: clients pin it.
func TestHostKeyIsStableAcrossLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hostkey")
	first, err := LoadOrGenerateHostKey(path)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	second, err := LoadOrGenerateHostKey(path)
	if err != nil {
		t.Fatalf("second load: %v", err)
	}
	if !sameKey(first.PublicKey(), second.PublicKey()) {
		t.Error("the host key changed between loads")
	}
	if got := HostKeyFingerprint(first.PublicKey()); !strings.HasPrefix(got, "SHA256:") {
		t.Errorf("fingerprint = %q", got)
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.HasPrefix(data, []byte("-----BEGIN PRIVATE KEY-----")) {
		t.Errorf("key file = %q, %v; want a PKCS#8 PEM block", data, err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("file mode = %v, %v; want 0600", info.Mode().Perm(), err)
		}
	}
	// With no path the key lives only in the process.
	a, _ := LoadOrGenerateHostKey("")
	b, _ := LoadOrGenerateHostKey("")
	if sameKey(a.PublicKey(), b.PublicKey()) {
		t.Error("two ephemeral keys are the same")
	}
}

// sameKey reports whether two public keys are the same key.
func sameKey(a, b ssh.PublicKey) bool {
	return bytes.Equal(a.Marshal(), b.Marshal())
}
