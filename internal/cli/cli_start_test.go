package cli

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"tailpaw/internal/agent"
	"tailpaw/internal/protocol"
)

// startTestEnabled gates the test that starts a real agent in the
// background: it leaves this process, through a console host on Windows,
// and has to be found and stopped again. Set TAILPAW_TEST_START=1 to run
// it.
func startTestEnabled(t *testing.T) {
	if os.Getenv("TAILPAW_TEST_START") == "" {
		t.Skip("set TAILPAW_TEST_START=1 to start a real agent in the background")
	}
}

// TestAgentStartStop is `tailpaw agent start` and `tailpaw agent stop` for
// real: the agent runs as a process of its own, started the way the login
// system starts it, and is found, reached and stopped from the command
// line.
func TestAgentStartStop(t *testing.T) {
	startTestEnabled(t)
	h := newHarness(t, nil)
	dir := filepath.Join(h.agentDir, "started")

	// A started agent runs with the options it remembers, as the login
	// system starts it with none: on the loopback interface only, with
	// nothing that leaves this machine.
	opts := defaultRunOptions()
	opts.Name, opts.Bind, opts.SSHPort = "bench-start", "127.0.0.1", 0
	opts.RelayPort, opts.DiscoverPort, opts.WAN = -1, 0, false
	if err := opts.save(dir); err != nil {
		t.Fatal(err)
	}
	var pid int
	// Whatever goes wrong, the agent is not left running on the machine.
	// It is killed only while it still answers as that process, so that a
	// process id given to something else in the meantime is left alone.
	t.Cleanup(func() {
		if pid <= 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := agent.DialControl(dir)
		if err != nil {
			return
		}
		defer conn.Close() //nolint:errcheck // done with it
		var status agentStatus
		if conn.Call(ctx, agent.MethodAgentStatus, protocol.PingRequest{}, &status) == nil && status.PID == pid {
			if p, err := os.FindProcess(pid); err == nil {
				p.Kill() //nolint:errcheck // the test could not stop it
			}
		}
	})

	type started struct {
		Running bool   `json:"running"`
		Started bool   `json:"started"`
		Name    string `json:"name"`
	}
	var st started
	h.json("agent", "start", "--data-dir", dir).into(t, &st)
	if !st.Running || !st.Started || st.Name != "bench-start" {
		t.Fatalf("agent start = %+v", st)
	}
	var status agentStatus
	h.json("agent", "status", "--data-dir", dir).into(t, &status)
	if status.PID <= 0 || status.PID == os.Getpid() {
		t.Fatalf("the started agent is not a process of its own: %+v", status)
	}
	pid = status.PID

	// It is found there, and nothing is started twice.
	st = started{}
	h.json("agent", "start", "--data-dir", dir).into(t, &st)
	if !st.Running || st.Started || st.Name != "bench-start" {
		t.Errorf("agent start with an agent running = %+v", st)
	}
	if r := h.run("agent", "start", "--data-dir", dir); r.exit != 0 || !strings.Contains(r.out, "already running") {
		t.Errorf("agent start, for a person: exit %d, stdout %q", r.exit, r.out)
	}
	if r := h.run("agent", "start", "--data-dir", dir, "--plain"); r.exit != 0 || !strings.Contains(r.out, "already running") {
		t.Errorf("agent start --plain with an agent running: exit %d, stdout %q", r.exit, r.out)
	}
	h.json("agent", "status", "--data-dir", dir).into(t, &status)
	if status.PID != pid {
		t.Errorf("the agent's process changed: %d, then %d", pid, status.PID)
	}

	// The started agent serves: it is paired with from the command line,
	// and a command runs on it. Discovery is what tells where.
	_, discPort, err := net.SplitHostPort(status.DiscoverAddr)
	if err != nil {
		t.Fatalf("the started agent answers no discovery: %+v", status)
	}
	h.discoverPort, _ = strconv.Atoi(discPort)
	var opened struct {
		Code string `json:"code"`
	}
	h.json("agent", "pair", "--yes", "--data-dir", dir).into(t, &opened)
	var paired reach
	h.json("add", "--lan", "--code", opened.Code, "--name", "laptop").into(t, &paired)
	if !paired.Reachable || paired.Route != "lan-direct" {
		t.Fatalf("add --lan = %+v", paired)
	}
	var ping pingResult
	h.json("ping", "bench-start").into(t, &ping)
	if ping.Route != "lan-direct" {
		t.Errorf("ping = %+v", ping)
	}
	if r := h.run("exec", "bench-start", "--", "echo from-the-started-agent"); r.exit != 0 || lines(r.out) != "from-the-started-agent\n" {
		t.Errorf("exec on the started agent: exit %d, stdout %q, stderr %q", r.exit, r.out, r.errOut)
	}

	// Stopped from the command line, it is gone for good.
	h.json("agent", "stop", "--data-dir", dir).into(t, &struct{}{})
	if _, up := agentRunning(context.Background(), dir); up {
		t.Fatal("the agent still answers after the stop")
	}
	// Its process ended, not only its control channel.
	deadline := time.Now().Add(10 * time.Second)
	for p, err := os.FindProcess(pid); err == nil && processAlive(p); {
		if time.Now().After(deadline) {
			t.Fatalf("the agent's process %d outlived the stop", pid)
		}
		time.Sleep(50 * time.Millisecond)
		p, _ = os.FindProcess(pid)
	}
	if _, err := os.Stat(filepath.Join(dir, "control.json")); err == nil {
		t.Error("the control endpoint outlived the agent")
	}
	h.json("agent", "start", "--data-dir", dir).into(t, &st)
	if !st.Running || !st.Started {
		t.Fatalf("agent start after a stop = %+v", st)
	}
	h.json("agent", "stop", "--data-dir", dir).into(t, &struct{}{})
}
