package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"tailpaw/internal/client"
	"tailpaw/internal/discover"
	"tailpaw/internal/protocol"
	"tailpaw/internal/testutil"
	"tailpaw/internal/tunnel/tunneltest"
)

// The command line is tested the way it is used: whole command lines, run
// in this process against a real agent (see package testutil), with their
// output and exit status checked. Only the terminal is a stand-in: nothing
// here is one, so no command waits for a person to type.

func TestMain(m *testing.M) {
	// Tests of `tailpaw agent start` and `tailpaw mcp` have this binary
	// started again as the program under test, with its arguments: then it
	// is that program, the agent or the MCP server, and not a test.
	if len(os.Args) > 1 && (os.Args[1] == "agent" || os.Args[1] == "mcp") {
		tunneltest.Hermetic()
		err := Execute(context.Background(), Options{Version: "0.1.0-test"}, os.Args[1:])
		if err != nil && err.Error() != "" {
			fmt.Fprintf(os.Stderr, "tailpaw: %v\n", err)
		}
		os.Exit(ExitCode(err))
	}
	testutil.Main(m)
}

// command picks a command line in the syntax of the device's default shell.
func command(windows, unix string) string {
	if runtime.GOOS == "windows" {
		return windows
	}
	return unix
}

// harness runs command lines with their data kept apart from the user's.
type harness struct {
	t            *testing.T
	agentDir     string
	clientDir    string
	discoverPort int
	// input is what commands read on their standard input; empty by default.
	input string
	// probe, when set, looks for devices on the LAN in place of the prober.
	probe func(ctx context.Context, keyFP [32]byte, hints []string) ([]discover.Result, error)
	// terminal says whether commands may ask a question, as when a person
	// runs them; they may not by default.
	terminal bool
	// service says whether the agent is installed as a system service
	// here, as `tailpaw agent start` asks. Nothing is asked of the real
	// machine.
	service bool
}

func newHarness(t *testing.T, device *testutil.Device) *harness {
	t.Helper()
	h := &harness{t: t, agentDir: t.TempDir(), clientDir: t.TempDir()}
	if device != nil {
		h.discoverPort = device.DiscoverPort()
	}
	return h
}

func (h *harness) options(stdin io.Reader, stdout, stderr io.Writer) Options {
	return Options{
		Version: "0.1.0-test", Stdout: stdout, Stderr: stderr, Stdin: stdin,
		AgentDir:     func() string { return h.agentDir },
		ClientDir:    func() string { return h.clientDir },
		DiscoverPort: h.discoverPort, Probe: h.probe,
		// And nothing probes from a real interface: a broadcast on that
		// network, and on Windows a firewall prompt for whoever runs it.
		DiscoverInterfaces: discover.LoopbackOnly,
		// Nothing here can answer a question, unless the test says so.
		Terminal: func() bool { return h.terminal },
		// And nothing is asked whether this machine has the service.
		ServiceRegistered: func() bool { return h.service },
	}
}

// result is what one command line came to.
type result struct {
	out, errOut string
	exit        int
	// data and e are the --json result's two halves, when it was one.
	data json.RawMessage
	e    *client.Error
}

// into decodes a --json result's data into v, and fails the test when the
// command did not succeed.
func (r result) into(t *testing.T, v any) {
	t.Helper()
	if r.exit != 0 || r.e != nil {
		t.Fatalf("the command exited with %d; error %+v; output:\n%s\n%s", r.exit, r.e, r.out, r.errOut)
	}
	if len(r.data) == 0 {
		t.Fatalf("the command printed no JSON data:\n%s\n%s", r.out, r.errOut)
	}
	if err := json.Unmarshal(r.data, v); err != nil {
		t.Fatalf("decoding the command's data: %v\n%s", err, r.out)
	}
}

// fails is the command's error, and fails the test when the command
// succeeded or failed with another code.
func (r result) fails(t *testing.T, code string) *client.Error {
	t.Helper()
	if r.exit == 0 {
		t.Fatalf("the command succeeded, where %s was expected:\n%s\n%s", code, r.out, r.errOut)
	}
	if r.e == nil || r.e.Code != code {
		t.Fatalf("the command failed with %+v (exit %d), want %s:\n%s\n%s", r.e, r.exit, code, r.out, r.errOut)
	}
	return r.e
}

// run runs one command line, without --json.
func (h *harness) run(args ...string) result {
	return h.execute(context.Background(), nil, args)
}

// json runs one command line with --json.
func (h *harness) json(args ...string) result {
	return h.execute(context.Background(), []string{"--json"}, args)
}

// execute runs flags and then args, with a bound on the time.
func (h *harness) execute(ctx context.Context, flags, args []string) result {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	// Both buffers take writes from more than one goroutine: a route that
	// lost a race goes on reporting to stderr after the command is done.
	var out, errOut syncBuffer
	err := Execute(ctx, h.options(strings.NewReader(h.input), &out, &errOut), append(append([]string{}, flags...), args...))
	r := result{out: out.String(), errOut: errOut.String(), exit: ExitCode(err)}
	// A --json result is one JSON object on stdout, whose ok says what
	// the exit status says.
	if slices.Contains(flags, "--json") {
		var envelope struct {
			OK    bool            `json:"ok"`
			Data  json.RawMessage `json:"data"`
			Error *client.Error   `json:"error"`
		}
		if jerr := json.Unmarshal([]byte(r.out), &envelope); jerr != nil {
			h.t.Fatalf("stdout is not one JSON object (%v), for %q:\n%s\n%s", jerr, strings.Join(args, " "), r.out, r.errOut)
		}
		if envelope.OK != (err == nil) {
			h.t.Fatalf("ok is %v where the exit status is %d, for %q:\n%s", envelope.OK, r.exit, strings.Join(args, " "), r.out)
		}
		r.data, r.e = envelope.Data, envelope.Error
	}
	return r
}

// running is a command line that keeps running until it is stopped.
type running struct {
	cancel  context.CancelFunc
	stdout  *syncBuffer
	done    chan error
	stopped bool
}

// start runs a command line in the background, until stop.
func (h *harness) start(args ...string) *running {
	h.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{cancel: cancel, stdout: &syncBuffer{}, done: make(chan error, 1)}
	errOut := &syncBuffer{}
	go func() {
		r.done <- Execute(ctx, h.options(strings.NewReader(h.input), r.stdout, errOut), args)
	}()
	h.t.Cleanup(func() {
		cancel()
		if r.stopped {
			return // stop already waited for it
		}
		select {
		case <-r.done:
		case <-time.After(20 * time.Second):
			h.t.Errorf("%q did not return after it was stopped; stderr:\n%s", strings.Join(args, " "), errOut.String())
		}
	})
	return r
}

// waitForOutput returns the command's stdout once want is in it.
func (r *running) waitForOutput(t *testing.T, want string, within time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		if out := r.stdout.String(); strings.Contains(out, want) {
			return out
		}
		if time.Now().After(deadline) {
			t.Fatalf("the command did not print %q within %v; it printed:\n%s", want, within, r.stdout.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// stop ends the command and returns what it did.
func (r *running) stop() error {
	if r.stopped {
		return nil
	}
	r.stopped = true
	r.cancel()
	return <-r.done
}

// syncBuffer is a bytes.Buffer that several goroutines may write to.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// lanDevice is a device this tool can pair with over the LAN.
func lanDevice(t *testing.T) *testutil.Device {
	t.Helper()
	return testutil.StartDevice(t, testutil.Options{Name: "bench-01", SSH: true, Relay: true, Discovery: true})
}

// pairLAN pairs this tool's data with the device from the command line,
// with a code the device's own command line opened.
func (h *harness) pairLAN(device *testutil.Device) {
	h.t.Helper()
	var opened struct {
		Code string `json:"code"`
	}
	h.json("agent", "pair", "--yes", "--data-dir", device.DataDir).into(h.t, &opened)
	if len(opened.Code) != 6 {
		h.t.Fatalf("the pairing code is %q", opened.Code)
	}
	var paired reach
	h.json("add", "--lan", "--code", opened.Code, "--name", "laptop").into(h.t, &paired)
	if !paired.Reachable || paired.Route != "lan-direct" || paired.Name != "bench-01" {
		h.t.Errorf("add --lan = %+v, want the device reached at once over the LAN", paired)
	}
}

// cmdLine is a command line written for cmd.exe on Windows, with the
// --shell that runs it; elsewhere the same for sh, with no --shell.
type cmdLine struct {
	flags []string
	text  string
}

func forCmd(windows, unix string) cmdLine {
	if runtime.GOOS == "windows" {
		return cmdLine{flags: []string{"--shell", "cmd"}, text: windows}
	}
	return cmdLine{text: unix}
}

// exec is the command line that runs it with exec, on the device.
func (c cmdLine) exec(flags ...string) []string {
	return append(append(append([]string{"exec"}, flags...), c.flags...), "bench-01", "--", c.text)
}

// start is the same with start.
func (c cmdLine) start() []string {
	return append(append([]string{"start"}, c.flags...), "bench-01", "--", c.text)
}

var (
	// slow prints a line, is quiet for a few seconds, and prints another.
	slow = forCmd(`echo start& ping -n 4 127.0.0.1 >nul& echo end`, `echo start; sleep 3; echo end`)
	hi   = forCmd("echo hi", "echo hi")
)

// lines is output as lines, without the device's choice of line end.
func lines(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }

// TestPairExecAndFollow is the route a person takes with a new device,
// and the promise exec makes (plan M3): a command that does not finish in
// time is handed off with a task id, keeps running, and is followed from
// another connection.
func TestPairExecAndFollow(t *testing.T) {
	device := lanDevice(t)
	h := newHarness(t, device)

	// Before pairing, the device is seen but not known, and cannot be
	// paired with while it is not accepting pairings.
	var found []client.Heard
	h.json("discover").into(t, &found)
	if len(found) != 1 || found[0].Device.Name != "bench-01" || found[0].PairedAs != "" || found[0].Device.Pairing || len(found[0].Answers) == 0 {
		t.Fatalf("discover = %+v", found)
	}
	h.json("exec", "bench-01", "--", "echo hi").fails(t, client.ErrDeviceNotFound)
	h.json("add", "--lan").fails(t, client.ErrPairingRequired)

	h.pairLAN(device)

	var devices []client.DeviceView
	h.json("devices").into(t, &devices)
	if len(devices) != 1 || devices[0].Name != "bench-01" || !devices[0].LANRelay || devices[0].LastPath != "lan-direct" {
		t.Fatalf("devices = %+v", devices)
	}
	// The relay addresses are credentials, and are not printed.
	if listing := h.json("devices").out; strings.Contains(listing, "wan_addr") || strings.Contains(listing, "lan_addr") {
		t.Errorf("devices --json carries a relay address:\n%s", listing)
	}
	var info protocol.DeviceInfo
	h.json("info").into(t, &info) // one device: it is the one meant
	if info.Name != "bench-01" || info.OS != runtime.GOOS || info.Shells.Default == "" || info.Tunnel.LANAddr != "" || info.LAN.LANMode != "both" {
		t.Errorf("info = %+v", info)
	}
	if !info.Forwarding.LoopbackOnly {
		t.Errorf("info does not say what a forwarded port reaches: %+v", info.Forwarding)
	}
	if r := h.run("info"); r.exit != 0 || !strings.Contains(r.out, "forwarding:  this device's own loopback services only") {
		t.Errorf("info for a person: exit %d, stdout %q", r.exit, r.out)
	}
	var ping pingResult
	h.json("ping", "bench-01").into(t, &ping)
	if ping.Device != "bench-01" || ping.Route != "lan-direct" {
		t.Errorf("ping = %+v", ping)
	}

	// A command that finishes comes back whole, with its exit status as
	// this tool's.
	if r := h.run("exec", "bench-01", "--", "echo hello-from-device"); r.exit != 0 || lines(r.out) != "hello-from-device\n" {
		t.Errorf("exec: exit %d, stdout %q, stderr %q", r.exit, r.out, r.errOut)
	}
	if r := h.run("exec", "bench-01", "--", "exit 3"); r.exit != 3 {
		t.Errorf("exit status of a command that exits with 3: %d (stderr %q)", r.exit, r.errOut)
	}
	if r := h.run(hi.exec()...); r.exit != 0 || lines(r.out) != "hi\n" {
		t.Errorf("exec in cmd's syntax: exit %d, stdout %q, stderr %q", r.exit, r.out, r.errOut)
	}
	var quick client.ExecResult
	h.json(hi.exec()...).into(t, &quick)
	if quick.Outcome != "success" || quick.ExitCode == nil || *quick.ExitCode != 0 || !strings.Contains(quick.Stdout.Text, "hi") || quick.Handoff {
		t.Errorf("exec --json = %+v", quick)
	}

	// One that does not finish within the wait is handed off: `tailpaw
	// exec dev --wait 1 -- "sleep 5"` returns running and a task id. The
	// wait is a bare number of seconds, as the protocol and the MCP tools
	// count them.
	var res client.ExecResult
	h.json(slow.exec("--wait", "1")...).into(t, &res)
	if !res.Handoff || res.Outcome != client.OutcomeHandoff || res.TaskID == "" || res.Task.Status != "running" || res.ExitCode != nil {
		t.Fatalf("a handed-off command = %+v", res)
	}
	if !strings.Contains(res.Stdout.Text, "start") || strings.Contains(res.Stdout.Text, "end") || res.StdoutNext == 0 || res.DurationMS < 900 {
		t.Errorf("what the handed-off command wrote so far = %+v", res)
	}
	id := res.TaskID

	// The same, for a person: what was written comes out, the stderr
	// says that it is still running and where to follow it, and the exit
	// status is 0: the tool did its work.
	if r := h.run(slow.exec("--wait", "1s")...); r.exit != 0 || !strings.Contains(r.out, "start") ||
		!strings.Contains(r.errOut, "still running as task") || strings.Contains(lines(r.out), "end") {
		t.Errorf("exec without --json: exit %d, stdout %q, stderr %q", r.exit, r.out, r.errOut)
	}

	// Each command is a task of its own, and nothing was started twice:
	// the two slow ones are the newest, both running.
	var tasks []struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	h.json("tasks", "bench-01").into(t, &tasks)
	if len(tasks) != 6 || tasks[1].ID != id || tasks[0].Status != "running" || tasks[1].Status != "running" || tasks[0].ID == id {
		t.Fatalf("tasks, newest first = %+v", tasks)
	}
	// From another connection: the output goes on where it was left, and
	// the task ends by itself.
	if r := h.run("output", "bench-01", tasks[0].ID, "--follow"); r.exit != 0 || !strings.Contains(lines(r.out), "end") {
		t.Errorf("output --follow of the second: exit %d, stdout %q, stderr %q", r.exit, r.out, r.errOut)
	}
	if r := h.run("output", "bench-01", id, "--offset", fmt.Sprint(res.StdoutNext), "--follow"); r.exit != 0 || strings.Contains(r.out, "start") || !strings.Contains(lines(r.out), "end") {
		t.Errorf("output --follow from the offset: exit %d, stdout %q, stderr %q", r.exit, r.out, r.errOut)
	}
	var page struct {
		Data string `json:"data"`
		EOF  bool   `json:"eof"`
	}
	h.json("output", "bench-01", id).into(t, &page)
	if !strings.Contains(page.Data, "start") || !strings.Contains(page.Data, "end") || !page.EOF {
		t.Errorf("the task's output from the start = %+v", page)
	}
	var ended struct {
		Status  string `json:"status"`
		Outcome string `json:"outcome"`
	}
	h.json("kill", "bench-01", id).into(t, &ended)
	if ended.Status != "finished" || ended.Outcome != "success" {
		t.Errorf("a task that ended by itself, killed afterwards = %+v", ended)
	}

	// A task this tool starts is ended with everything it started.
	var started struct {
		Task struct {
			ID string `json:"id"`
		} `json:"task"`
	}
	h.json(slow.start()...).into(t, &started)
	if started.Task.ID == "" {
		t.Fatalf("start = %+v", started)
	}
	h.json("kill", "bench-01", "no-such-task").fails(t, client.ErrRemote)
	// The command is given time to have written its first line. A kill that
	// comes first has nothing to keep: how long a shell takes to start is
	// about how long this tool takes to ask for the kill, and on Linux the
	// kill won three times in five.
	page.Data, page.EOF = "", false
	deadline := time.Now().Add(15 * time.Second)
	for !strings.Contains(page.Data, "start") && time.Now().Before(deadline) {
		h.json("output", "bench-01", started.Task.ID).into(t, &page)
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(page.Data, "start") {
		t.Fatalf("the command wrote nothing in time: %+v", page)
	}
	var killed protocol.TaskInfo
	h.json("kill", "bench-01", started.Task.ID).into(t, &killed)
	if killed.Outcome != "killed" || killed.ID != started.Task.ID {
		t.Errorf("a killed task = %+v", killed)
	}
	// A killed task's output is still there to be read.
	if r := h.run("output", "bench-01", killed.ID); r.exit != 0 || !strings.Contains(lines(r.out), "start") {
		t.Errorf("output of a killed task: exit %d, stdout %q", r.exit, r.out)
	}
}

// localName is what a device calls this tool when it enrolls the key with
// no name given: this computer's name.
func (h *harness) localName() string {
	h.t.Helper()
	c, err := client.Open(client.Config{DataDir: h.clientDir})
	if err != nil {
		h.t.Fatal(err)
	}
	return c.Name()
}
