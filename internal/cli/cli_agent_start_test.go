package cli

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"tailpaw/internal/client"
)

// TestAgentStartOnADeviceWithAService: the agent is installed as a system
// service, and it is not running. `tailpaw agent start` would start one
// more process, under this account and outside the service manager, which
// would neither know it runs nor be able to stop it. It says how to start
// the service instead, and starts nothing: nothing answers for the data
// directory it was given, where a process it started would.
func TestAgentStartOnADeviceWithAService(t *testing.T) {
	h := newHarness(t, nil)
	h.service = true
	t.Cleanup(func() { h.run("agent", "stop") }) //nolint:errcheck // in case the test is what is wrong

	r := h.run("agent", "start")
	if r.exit != 1 || r.out != "" {
		t.Errorf("for a person: exit %d, stdout %q, stderr %q", r.exit, r.out, r.errOut)
	}
	want := "Start-Service Tailpaw"
	switch runtime.GOOS {
	case "linux":
		want = "sudo systemctl start tailpaw"
	case "darwin":
		want = "sudo launchctl kickstart system/com.tailpaw.agent"
	}
	if !strings.Contains(r.errOut, "installed as the service Tailpaw") || !strings.Contains(r.errOut, want) {
		t.Errorf("stderr = %q, want that it is a service and how to start it (%s)", r.errOut, want)
	}
	if e := h.json("agent", "start").fails(t, client.ErrUnsupported); e.Hint == "" || e.Retryable {
		t.Errorf("for a program: %+v", e)
	}
	if _, running := agentRunning(context.Background(), h.agentDir); running {
		t.Error("a process was started all the same")
	}
}
