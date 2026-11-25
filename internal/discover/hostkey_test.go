package discover

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// realHostKey is a host key fingerprint in the form the agent reports one:
// ssh.FingerprintSHA256 of a fresh key.
func realHostKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.FingerprintSHA256(key)
}

// TestHostKeyFingerprintIsWhatSSHPrints pins the validator to the real
// format. The standard base64 of a sum has "+" and "/" in it often enough
// that a validator written for the URL-safe alphabet, or for padded input,
// refuses most real fingerprints; that is how an agent once announced
// nothing at all.
func TestHostKeyFingerprintIsWhatSSHPrints(t *testing.T) {
	seen := map[byte]bool{}
	for range 400 {
		fp := realHostKey(t)
		if !validHostKeyFP(fp) {
			t.Fatalf("the fingerprint ssh prints is not accepted: %s", fp)
		}
		for i := range len(fp) - len("SHA256:") {
			c := fp[len("SHA256:")+i]
			if c == '+' || c == '/' {
				seen[c] = true
			}
		}
	}
	if !seen['+'] || !seen['/'] {
		t.Errorf("the sample did not cover both of the characters that tell the alphabets apart: %v", seen)
	}
	for _, bad := range []string{
		"", "sha256:AAAA", "MD5:AAAA", "SHA256:",
		"SHA256:" + strings.Repeat("A", 42), "SHA256:" + strings.Repeat("A", 44),
		"SHA256:" + strings.Repeat("A", 43) + "=", // padded
		"SHA256:" + strings.Repeat("-", 43),       // the URL-safe alphabet
		"SHA256:" + strings.Repeat("A", 42) + "B*", "SHA256:not*base64*",
	} {
		if validHostKeyFP(bad) {
			t.Errorf("%q is accepted", bad)
		}
	}
}

// testHostKey is one real fingerprint, for fixtures that have no *testing.T.
var testHostKey = newHostKey()

func newHostKey() string {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return ssh.FingerprintSHA256(key)
}
