package client

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"

	"tailpaw/internal/registry"
)

// TestClassifyHandshake is about what a failed SSH handshake is taken for.
// x/crypto/ssh says "handshake failed" of every failure, so that alone
// says nothing: the device refusing this tool's key is one thing, and a
// tunnel too slow for the handshake or a connection cut short is the
// network's.
func TestClassifyHandshake(t *testing.T) {
	device := registry.Device{Name: "bench-01"}
	tunnel := route{path: registry.PathTunnelWAN}
	timedOut := &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}
	for _, tc := range []struct {
		name string
		err  error
		code string
		// retryable and paired say what the error advises.
		retryable bool
		pairs     bool
	}{
		{"the device cannot authenticate the key", errors.New("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none publickey], no supported methods remain"),
			ErrAuthFailed, false, true},
		{"the handshake timed out", fmt.Errorf("ssh: handshake failed: %w", timedOut), ErrTimeout, true, false},
		{"the connection ended", errors.New("ssh: handshake failed: EOF"), ErrUnreachable, true, false},
		{"the connection was reset", errors.New("ssh: handshake failed: read tcp 10.0.0.1:5000->10.0.0.2:22: connection reset by peer"), ErrUnreachable, true, false},
	} {
		e := AsError(classifyHandshake(tc.err, device, tunnel))
		if e.Code != tc.code || e.Retryable != tc.retryable || strings.Contains(e.Hint, "agent pair") != tc.pairs {
			t.Errorf("%s: %+v; want %s, retryable %v, advice to pair %v", tc.name, e, tc.code, tc.retryable, tc.pairs)
		}
		if e.Code != ErrAuthFailed && !strings.Contains(e.Message, "bench-01") {
			t.Errorf("%s: the message does not name the device: %q", tc.name, e.Message)
		}
	}
	mismatch := AsError(classifyHandshake(errors.New("ssh: host key mismatch"), device, tunnel))
	if mismatch.Code != ErrHostKeyMismatch || mismatch.Retryable {
		t.Errorf("a different host key = %+v", mismatch)
	}
}
