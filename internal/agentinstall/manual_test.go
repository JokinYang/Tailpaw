package agentinstall

import (
	"context"
	"os"
	"testing"
)

// TestManualNativeReads runs the real backends and the real Doctor against
// this machine, read-only: it is how a change to the parsers is tried on
// an actual Windows or Linux. Nothing here writes, registers or deletes.
//
//	TAILPAW_INSTALL_MANUAL=1 go test ./internal/agentinstall/ -run TestManualNativeReads -v
//
// TAILPAW_INSTALL_MANUAL_EXE names the executable to examine; the default
// is the test binary, which usually has no firewall rules at all.
func TestManualNativeReads(t *testing.T) {
	if os.Getenv("TAILPAW_INSTALL_MANUAL") == "" {
		t.Skip("set TAILPAW_INSTALL_MANUAL=1 to ask this machine about itself")
	}
	nativeReads(t)
	opts := Options{Exe: os.Getenv("TAILPAW_INSTALL_MANUAL_EXE")}
	in, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("exe: %s", in.opts.Exe)

	status, err := in.Installed(context.Background())
	t.Logf("installed: %+v err=%v", status, err)
	for _, d := range status.Details {
		t.Logf("  %s", d)
	}

	// The control channel is left out: it is the one read that depends on
	// which account runs the agent.
	finds, err := Doctor(context.Background(), opts, WithoutControlChannel())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range finds {
		t.Logf("[%s] %s\n      %s\n      fix: %s", f.Severity, f.Title, f.Detail, f.Fix)
	}
}
