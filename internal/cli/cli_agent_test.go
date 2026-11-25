package cli

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"tailpaw/internal/client"
	"tailpaw/internal/testutil"
)

// TestAgentStatusHidesTheTunnelAddress is a device with a public relay:
// its address through it is in the status the agent keeps, and is left
// out of what `tailpaw agent status` prints, in JSON as in text.
func TestAgentStatusHidesTheTunnelAddress(t *testing.T) {
	device := testutil.StartDevice(t, testutil.Options{Name: "bench-01", SSH: true, Relay: true, WANRelay: true})
	h := newHarness(t, device)
	pairing := device.PairingString()
	if len(pairing) < 80 {
		t.Fatalf("the device has no pairing string: %q", pairing)
	}
	// The public relay instance registers with its relay a moment after
	// the agent starts; status reports it as ready once it has.
	var st agentStatus
	deadline := time.Now().Add(20 * time.Second)
	for {
		h.json("agent", "status", "--data-dir", device.DataDir).into(t, &st)
		if st.Device.Tunnel.WANReady {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the public relay instance was never ready: %+v", st.Device.Tunnel)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The address is the a= parameter's value.
	_, address, _ := strings.Cut(pairing, "&a=")
	address, _, _ = strings.Cut(address, "&")
	for _, r := range []result{h.json("agent", "status", "--data-dir", device.DataDir), h.run("agent", "status", "--data-dir", device.DataDir)} {
		if r.exit != 0 {
			t.Errorf("agent status: exit %d, stderr %q", r.exit, r.errOut)
		}
		if strings.Contains(r.out, address[10:50]) || strings.Contains(r.out, pairing) {
			t.Errorf("agent status carries the device's address through the public relay:\n%s", r.out)
		}
	}
	if st.Device.Tunnel.LANAddr != "" || st.Device.Tunnel.WANAddr != "" {
		t.Errorf("status of the tunnel = %+v; it says whether there is an address, never what it is", st.Device.Tunnel)
	}
	if r := h.run("agent", "status", "--data-dir", device.DataDir); !strings.Contains(r.out, "public relay") || !strings.Contains(r.out, "ready") {
		t.Errorf("agent status, for a person: %q", r.out)
	}
}

// agentProcess is an agent run by `tailpaw agent run` in this process.
type agentProcess struct {
	done    chan error
	stop    context.CancelFunc
	dir     string
	stopped bool
}

// runAgentHere runs `tailpaw agent run` on dir in this process, with args,
// and returns once its control channel answers. It is stopped when the
// test ends, and may be stopped before.
func (h *harness) runAgentHere(t *testing.T, dir string, args ...string) *agentProcess {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	p := &agentProcess{done: make(chan error, 1), stop: cancel, dir: dir}
	go func() {
		p.done <- Execute(ctx, h.options(strings.NewReader(""), io.Discard, io.Discard), append([]string{"agent", "run", "--data-dir", dir}, args...))
	}()
	t.Cleanup(func() {
		cancel()
		if p.stopped {
			return // waitForStop already saw it return
		}
		select {
		case <-p.done:
		case <-time.After(20 * time.Second):
			t.Errorf("agent run on %s did not return after it was stopped", dir)
		}
	})
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, up := agentRunning(ctx, dir); up {
			return p
		}
		select {
		case err := <-p.done:
			cancel()
			t.Fatalf("agent run ended at once with %v", err)
		case <-time.After(50 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("the agent did not come up")
		}
	}
}

// waitForStop ends the agent and waits for `agent run` to return.
func (p *agentProcess) waitForStop(t *testing.T) {
	t.Helper()
	p.stopped = true
	p.stop()
	select {
	case err := <-p.done:
		if err != nil && err.Error() != "" {
			t.Errorf("agent run returned %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("agent run did not return after the stop")
	}
}

// agentStatus is the agent's answer to `tailpaw agent status --data-dir dir`.
type agentStatus struct {
	Name         string `json:"name"`
	DataDir      string `json:"data_dir"`
	SSHAddr      string `json:"ssh_addr"`
	DiscoverAddr string `json:"discover_addr"`
	HostKey      string `json:"host_key"`
	PID          int    `json:"pid"`
	Device       struct {
		LAN struct {
			SSHPort  int      `json:"ssh_port"`
			DERPPort int      `json:"derp_port"`
			IPs      []string `json:"ips"`
			LANMode  string   `json:"lan_mode"`
		} `json:"lan"`
		Tunnel struct {
			WANAddr  string `json:"wan_addr"`
			LANAddr  string `json:"lan_addr"`
			WANReady bool   `json:"wan_ready"`
			WANError string `json:"wan_error"`
		} `json:"tunnel"`
	} `json:"device"`
	Clients []struct {
		Name string `json:"name"`
		Via  string `json:"via"`
	} `json:"clients"`
	Pairing struct {
		WindowOpen    bool   `json:"window_open"`
		AutoApprove   bool   `json:"auto_approve"`
		AttemptsLeft  int    `json:"attempts_left"`
		CodeAvailable bool   `json:"code_available"`
		WindowUntil   string `json:"window_until"`
	} `json:"pairing"`
}

// TestAgentCommands is the device side of the command line against an
// agent that runs in this process: status, devices, pair, logs, stop.
func TestAgentCommands(t *testing.T) {
	h := newHarness(t, nil)
	dir := filepath.Join(h.agentDir, "device")
	agent := h.runAgentHere(t, dir, "--name", "bench-run", "--bind", "127.0.0.1", "--ssh-port", "0",
		"--relay-port", "0", "--discover-port", "0", "--no-wan")

	var st agentStatus
	h.json("agent", "status", "--data-dir", dir).into(t, &st)
	if st.Name != "bench-run" || st.DataDir != dir || st.PID != os.Getpid() || !strings.HasPrefix(st.SSHAddr, "127.0.0.1:") {
		t.Errorf("status = %+v", st)
	}
	if st.Device.LAN.LANMode != "both" || st.Device.LAN.SSHPort == 0 || st.Device.LAN.DERPPort == 0 || len(st.Device.LAN.IPs) == 0 {
		t.Errorf("status of the LAN = %+v", st.Device.LAN)
	}
	// The public relay was turned off: there is no address through it,
	// and status says why, where an address would be.
	if st.HostKey == "" || st.Device.Tunnel.WANReady || st.Device.Tunnel.WANAddr != "" || st.Device.Tunnel.WANError == "" {
		t.Errorf("status of the tunnel = %+v", st.Device.Tunnel)
	}
	if r := h.run("agent", "status", "--data-dir", dir); r.exit != 0 || !strings.Contains(r.out, "bench-run") || !strings.Contains(r.out, "LAN relay") || !strings.Contains(r.out, "turned off") {
		t.Errorf("agent status, for a person: exit %d, stdout %q", r.exit, r.out)
	}
	if r := h.run("agent", "status", "--data-dir", filepath.Join(dir, "nowhere")); r.exit != 1 || !strings.Contains(r.errOut, "agent running") {
		t.Errorf("agent status with no agent: exit %d, stderr %q", r.exit, r.errOut)
	}
	h.json("agent", "status", "--data-dir", filepath.Join(dir, "nowhere")).fails(t, client.ErrRemote)

	if r := h.run("agent", "devices", "--data-dir", dir); r.exit != 0 || !strings.Contains(r.out, "No client") {
		t.Errorf("agent devices: exit %d, %q", r.exit, r.out)
	}
	var devices []struct {
		Name string `json:"name"`
	}
	h.json("agent", "devices", "--data-dir", dir).into(t, &devices)
	if devices == nil || len(devices) != 0 {
		t.Errorf("agent devices --json = %q, want an empty list", h.json("agent", "devices", "--data-dir", dir).out)
	}

	// A pairing window from the device's side, for nobody in particular.
	var pair struct {
		Code          string `json:"code"`
		WindowUntil   string `json:"window_until"`
		AutoApproved  bool   `json:"approved_automatically"`
		PairingString string `json:"pairing_string"`
		CodeExpiresAt string `json:"code_expires_at"`
	}
	h.json("agent", "pair", "--yes", "--data-dir", dir).into(t, &pair)
	if len(pair.Code) != 6 || pair.WindowUntil == "" || !pair.AutoApproved || pair.PairingString == "" || pair.CodeExpiresAt == "" {
		t.Errorf("agent pair --yes = %+v", pair)
	}
	if !strings.HasPrefix(pair.PairingString, "tailpaw://v1?n=bench-run&a=") {
		t.Errorf("the pairing string = %q", pair.PairingString)
	}
	h.json("agent", "status", "--data-dir", dir).into(t, &st)
	if !st.Pairing.WindowOpen || !st.Pairing.AutoApprove || !st.Pairing.CodeAvailable || st.Pairing.WindowUntil == "" {
		t.Errorf("the pairing window = %+v", st.Pairing)
	}
	// Without --yes it needs a terminal to confirm keys on, and this is
	// not one: it says so rather than open a window nobody can use.
	e := h.json("agent", "pair", "--data-dir", dir).fails(t, client.ErrInvalid)
	if !strings.Contains(e.Message, "terminal") {
		t.Errorf("agent pair with no terminal = %+v", e)
	}

	// The logs are the agent's own lines, newest last.
	var logs struct {
		Lines []string `json:"lines"`
	}
	h.json("agent", "logs", "--lines", "5", "--data-dir", dir).into(t, &logs)
	if len(logs.Lines) == 0 || len(logs.Lines) > 5 {
		t.Errorf("agent logs = %+v", logs)
	}
	if r := h.run("agent", "logs", "--lines", "200", "--data-dir", dir); r.exit != 0 || !strings.Contains(r.out, "direct SSH on 127.0.0.1") {
		t.Errorf("agent logs, for a person: exit %d, %d bytes", r.exit, len(r.out))
	}

	// The device is reached with the pairing string from a client that
	// is nothing to do with this test's harness: its key is enrolled as
	// the first one, and shows in the device's list.
	other := newHarness(t, nil)
	other.discoverPort = 0
	var added reach
	other.json("--no-discover", "add", pair.PairingString).into(t, &added)
	if !added.Reachable || added.Route != "tunnel-wan" {
		t.Fatalf("add with the pairing string = %+v", added)
	}
	h.json("agent", "devices", "--data-dir", dir).into(t, &devices)
	if len(devices) != 1 || devices[0].Name != other.localName() {
		t.Fatalf("agent devices = %+v", devices)
	}
	var revoked struct {
		Revoked bool `json:"revoked"`
	}
	h.json("agent", "revoke", "--data-dir", dir, other.localName()).into(t, &revoked)
	if !revoked.Revoked {
		t.Errorf("revoke = %+v", revoked)
	}
	h.json("agent", "revoke", "--all", "--data-dir", dir).into(t, &revoked)

	h.json("agent", "stop", "--data-dir", dir).into(t, &struct{}{})
	agent.waitForStop(t)
	if _, up := agentRunning(context.Background(), dir); up {
		t.Error("the agent still answers after the stop")
	}
	if _, err := os.Stat(filepath.Join(dir, "control.json")); err == nil {
		t.Error("the control endpoint outlived the agent")
	}
}

// TestAgentRunRemembersOptions is what makes the login system start the
// agent the way it was last told to: what `agent run` was given once is
// what `agent run` does with nothing.
func TestAgentRunRemembersOptions(t *testing.T) {
	h := newHarness(t, nil)
	dir := filepath.Join(h.agentDir, "device")
	agent := h.runAgentHere(t, dir, "--name", "bench-run", "--bind", "127.0.0.1", "--ssh-port", "0",
		"--relay-port", "-1", "--discover-port", "-1", "--no-wan", "--discovery", "hidden")
	h.json("agent", "stop", "--data-dir", dir).into(t, &struct{}{})
	agent.waitForStop(t)

	opts, err := loadRunOptions(dir)
	if err != nil {
		t.Fatal(err)
	}
	if opts.Bind != "127.0.0.1" || opts.Name != "bench-run" || opts.RelayPort != portOff || opts.DiscoverPort != portOff || opts.WAN || opts.Discovery != "hidden" {
		t.Errorf("remembered options = %+v", opts)
	}
	agent = h.runAgentHere(t, dir) // nothing said: what was remembered
	var st agentStatus
	h.json("agent", "status", "--data-dir", dir).into(t, &st)
	if st.Name != "bench-run" || !strings.HasPrefix(st.SSHAddr, "127.0.0.1:") || st.Device.LAN.DERPPort != 0 || st.Device.Tunnel.WANAddr != "" || st.Device.Tunnel.WANError == "" {
		t.Errorf("status of an agent started with no options = %+v", st)
	}
	if st.Device.LAN.LANMode != "direct" {
		t.Errorf("LAN mode with no relay = %q, want direct", st.Device.LAN.LANMode)
	}
	// A second agent cannot serve the same data directory while the first
	// does: it says so and stops, leaving the first alone.
	var otherErr bytes.Buffer
	second := make(chan error, 1)
	go func() {
		second <- Execute(context.Background(), h.options(strings.NewReader(""), io.Discard, &otherErr), []string{"agent", "run", "--data-dir", dir})
	}()
	select {
	case <-second:
		if !strings.Contains(otherErr.String(), "already running") {
			t.Errorf("a second agent on the same data directory said %q", otherErr.String())
		}
	case <-time.After(10 * time.Second):
		t.Error("a second agent on the same data directory runs")
	}
	h.json("agent", "status", "--data-dir", dir).into(t, &st)
	if st.PID != os.Getpid() {
		t.Error("the second agent took the first one's place")
	}
	// `agent start` finds the first there, and starts nothing.
	var started struct {
		Running bool   `json:"running"`
		Started bool   `json:"started"`
		Name    string `json:"name"`
	}
	h.json("agent", "start", "--data-dir", dir).into(t, &started)
	if !started.Running || started.Started || started.Name != "bench-run" {
		t.Errorf("agent start with an agent running = %+v", started)
	}
	if r := h.run("agent", "start", "--data-dir", dir); r.exit != 0 || !strings.Contains(r.out, "already running") {
		t.Errorf("agent start, for a person: exit %d, stdout %q", r.exit, r.out)
	}
	h.json("agent", "stop", "--data-dir", dir).into(t, &struct{}{})
	agent.waitForStop(t)
}

// TestInstallPlans are the commands that change the device's setup, each
// as a dry run: the plan is printed, and nothing is done. Doctor only
// looks, so it runs for real.
func TestInstallPlans(t *testing.T) {
	type plan struct {
		Platform string `json:"platform"`
		Actions  []struct {
			Title   string `json:"title"`
			Command string `json:"command"`
			Skipped string `json:"skipped"`
			Err     string `json:"error"`
		} `json:"actions"`
		Notes []string `json:"notes"`
		Error string   `json:"error"`
	}
	for _, name := range []string{"install", "uninstall", "firewall"} {
		var p plan
		h := newHarness(t, nil)
		h.json("agent", name, "--dry-run", "--data-dir", h.agentDir).into(t, &p)
		// On Linux a firewall is not the agent's to change: `agent
		// firewall` says so and plans nothing, with no step at all.
		noSteps := name == "firewall" && runtime.GOOS != "windows"
		if (len(p.Actions) == 0) != noSteps || p.Error != "" || noSteps && len(p.Notes) == 0 {
			t.Errorf("agent %s --dry-run = %+v", name, p)
		}
		if r := h.run("agent", name, "--dry-run", "--data-dir", h.agentDir); r.exit != 0 || !strings.Contains(r.out, "would do") {
			t.Errorf("agent %s --dry-run, for a person: exit %d, stdout %q", name, r.exit, r.out)
		}
	}
	h := newHarness(t, nil)
	h.json("agent", "install", "--mode", "nonsense", "--dry-run").fails(t, client.ErrRemote)
	h.json("agent", "install", "--firewall-profile", "public,any", "--dry-run").fails(t, client.ErrRemote)

	var report struct {
		Findings []struct {
			Severity string `json:"severity"`
			Title    string `json:"title"`
			Detail   string `json:"detail"`
			Fix      string `json:"fix"`
		} `json:"findings"`
		Worst string `json:"worst"`
	}
	h.json("agent", "doctor", "--data-dir", h.agentDir).into(t, &report)
	if len(report.Findings) == 0 {
		t.Fatal("doctor found nothing to say")
	}
	for _, f := range report.Findings {
		if f.Severity != "ok" && f.Severity != "warn" && f.Severity != "error" {
			t.Errorf("a finding has the severity %q", f.Severity)
		}
		if f.Title == "" {
			t.Errorf("a finding has no title: %+v", f)
		}
	}
	t.Logf("doctor said: %+v", report)
	// Whatever it found, the exit status says whether something is broken.
	r := h.run("agent", "doctor", "--data-dir", h.agentDir)
	want := 0
	if report.Worst == "error" {
		want = 1
	}
	if r.exit != want || !strings.Contains(r.out, report.Findings[0].Title) {
		t.Errorf("doctor, for a person: exit %d, want %d; stdout:\n%s", r.exit, want, r.out)
	}
}
