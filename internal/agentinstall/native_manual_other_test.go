//go:build !windows && !linux && !darwin

package agentinstall

import "testing"

// nativeReads has nothing to ask on a platform without backends.
func nativeReads(*testing.T) {}
