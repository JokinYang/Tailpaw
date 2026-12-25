//go:build linux || darwin

package agentinstall

import (
	"os/user"
	"testing"
)

// nativeReads is the Linux and macOS part of TestManualNativeReads.
func nativeReads(t *testing.T) {
	t.Helper()
	elevated, err := rootElevated()
	t.Logf("elevated (root): %v (err %v)", elevated, err)
	if u, err := user.Current(); err == nil {
		t.Logf("user: %s, home %s", u.Username, u.HomeDir)
	}
}
