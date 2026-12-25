package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"tailpaw/internal/agent"
	"tailpaw/internal/client"
	"tailpaw/internal/protocol"
	"tailpaw/internal/registry"
	"tailpaw/internal/testutil"
)

// TestErrors is the failure side of the contract: every failure has a code
// an agent can act on, and a hint where one helps.
func TestErrors(t *testing.T) {
	b := newBench(t, testutil.Options{})
	s := run(t, b.server())
	cs := s.connect("")

	// A device that is not paired: the hint names the ones that are.
	e := ask(t, cs, "exec", map[string]any{"device": "nope", "command": "echo hi", "shell": shell()}).failure(t, client.ErrDeviceNotFound)
	if e.Retryable || !strings.Contains(e.Hint, "bench-01") {
		t.Errorf("an unknown device = %+v", e)
	}

	// What the device refuses comes back as the device said it.
	e = ask(t, cs, "task_output", map[string]any{"task_id": "no-such-task"}).failure(t, client.ErrRemote)
	if !strings.Contains(e.Message, "no task with id") {
		t.Errorf("a task that is not there = %+v", e)
	}
	e = ask(t, cs, "exec", map[string]any{"command": "echo hi", "shell": "no-such-shell"}).failure(t, client.ErrRemote)
	if !strings.Contains(e.Message, "shell") {
		t.Errorf("a shell the device does not have = %+v", e)
	}

	// What a call asks for that cannot work is refused here, before a round
	// trip, and says what to do instead.
	for _, tc := range []struct {
		tool string
		args map[string]any
		want string
	}{
		{"exec", map[string]any{"command": "echo hi", "encoding": "latin1"}, "encoding"},
		{"exec", map[string]any{"command": strings.Repeat("x", maxCommand+1)}, "file"},
		{"exec", map[string]any{"command": "echo hi", "wait_s": -1}, "wait_s"},
		{"task_start", map[string]any{"command": "echo hi", "timeout_s": -5}, "timeout_s"},
		{"task_output", map[string]any{"task_id": "t", "offset": -1}, "offset"},
		{"task_write", map[string]any{"task_id": "t", "data": "a", "data_base64": "YQ=="}, "both"},
		{"task_write", map[string]any{"task_id": "t", "data_base64": "not base64!"}, "base64"},
		{"task_write", map[string]any{"task_id": "t", "data": strings.Repeat("x", maxWrite+1)}, "upload"},
		{"write_file", map[string]any{"path": "x", "mode": "rwx"}, "octal"},
		{"read_file", map[string]any{"path": "x", "max_bytes": 1 << 30}, "download"},
		{"forward", map[string]any{"forwards": []string{"abc"}}, "port mapping"},
		{"forward", map[string]any{"forwards": []string{"0"}}, "port mapping"},
		{"forward", map[string]any{"forwards": []string{}}, "at least one"},
		{"pty_resize", map[string]any{"task_id": "t", "cols": 0, "rows": 0}, "1 or more"},
	} {
		e := ask(t, cs, tc.tool, tc.args).failure(t, client.ErrInvalid)
		if !strings.Contains(e.Message+" "+e.Hint, tc.want) {
			t.Errorf("%s %v does not mention %q: %+v", tc.tool, tc.args, tc.want, e)
		}
	}

	// Arguments that do not match the schema are refused by the SDK before
	// the tool runs. They wear the envelope all the same, so that an agent
	// reads one shape whatever went wrong.
	e = ask(t, cs, "exec", map[string]any{}).failure(t, client.ErrInvalid)
	if !strings.Contains(e.Message, "command") {
		t.Errorf("a missing command = %+v", e)
	}
	e = ask(t, cs, "task_output", map[string]any{"task_id": "t", "wait_s": "later"}).failure(t, client.ErrInvalid)
	if !strings.Contains(e.Message, "wait_s") {
		t.Errorf("a wait_s of the wrong type = %+v", e)
	}
	ask(t, cs, "exec", map[string]any{"command": "echo hi", "bogus": 1}).failure(t, client.ErrInvalid)

	// A tool that is not there is another matter: a client asked for
	// something the server never had, which is a protocol error.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "no_such_tool", Arguments: map[string]any{}}); err == nil {
		t.Error("calling a tool that is not there worked")
	}
}

// TestWhichDevice is the device argument: left out, it is the only paired
// device. With none paired, or with several, the error says so, and which.
func TestWhichDevice(t *testing.T) {
	none := &bench{t: t, dir: t.TempDir(), logs: &syncBuffer{}}
	cs := run(t, none.server()).connect("")
	var devices []deviceView
	ask(t, cs, "list_devices", nil).into(t, &devices)
	if len(devices) != 0 {
		t.Errorf("list_devices with nothing paired = %+v", devices)
	}
	e := ask(t, cs, "device_info", nil).failure(t, client.ErrDeviceNotFound)
	if !strings.Contains(e.Hint, "tailpaw add") {
		t.Errorf("with nothing paired = %+v", e)
	}
	ask(t, cs, "device_info", map[string]any{"device": "x"}).failure(t, client.ErrDeviceNotFound)

	// A second entry, the same device under another name, is all it takes
	// for the device to have to be named.
	b := newBench(t, testutil.Options{})
	twin, err := b.client.Device("bench-01")
	if err != nil {
		t.Fatal(err)
	}
	twin.Name, twin.ID = "bench-02", ""
	if err := b.client.StoreDevice(twin); err != nil {
		t.Fatal(err)
	}
	cs = run(t, b.server()).connect("")
	e = ask(t, cs, "device_info", nil).failure(t, client.ErrInvalid)
	if !strings.Contains(e.Hint, "bench-01") || !strings.Contains(e.Hint, "bench-02") {
		t.Errorf("with two devices paired = %+v", e)
	}
	ask(t, cs, "device_info", map[string]any{"device": "bench-02"}).into(t, new(protocol.DeviceInfo))
}

// TestRefused is the device no longer letting this tool's key in. The error
// says that, rather than that the device is away, and what to do about it.
func TestRefused(t *testing.T) {
	b := newBench(t, testutil.Options{})
	b.device.Revoke("laptop")
	// The window the pairing opened is still approving keys that come
	// through a tunnel. One that refuses closes that way back in.
	b.device.OpenPairingAnswering(func(agent.ControlConfirmRequest) bool { return false })
	cs := run(t, b.server()).connect("")

	e := ask(t, cs, "device_info", nil).failure(t, client.ErrAuthFailed)
	if e.Retryable || !strings.Contains(e.Hint, "agent pair") {
		t.Errorf("a revoked key = %+v", e)
	}
}

// TestUnreachable is a device that went away. It is worth another try, and
// the error tells what each route came to, without saying where a tunnel
// goes.
func TestUnreachable(t *testing.T) {
	b := newBench(t, testutil.Options{})
	s := run(t, b.server())
	cs := s.connect("")
	ask(t, cs, "device_info", nil).into(t, new(protocol.DeviceInfo))

	b.device.Agent.Close()
	gone := func() *client.Error {
		return ask(t, cs, "exec", map[string]any{"command": "echo hi", "shell": shell()}).failure(t, client.ErrUnreachable)
	}
	e := gone()
	if strings.Contains(e.Hint, "not known whether") {
		// The call was on the open session before that had noticed its end.
		// The next one connects again, and finds nobody.
		e = gone()
	}
	if !e.Retryable || e.Hint == "" {
		t.Errorf("a device that is gone = %+v", e)
	}
	attempts, ok := e.Detail.([]any)
	if !ok || len(attempts) == 0 {
		t.Fatalf("the error does not say what the routes came to: %+v", e)
	}
	for _, a := range attempts {
		m, _ := a.(map[string]any)
		if m["path"] == "" || m["code"] == "" || m["error"] == "" {
			t.Errorf("an attempt = %v", m)
		}
		if m["path"] != string(registry.PathLANDirect) && m["address"] != "" {
			t.Errorf("a tunnel route tells its address: %v", m)
		}
	}
	// What needs no device still works.
	var devices []deviceView
	ask(t, cs, "list_devices", nil).into(t, &devices)
	if len(devices) != 1 {
		t.Errorf("list_devices = %+v", devices)
	}
}

// TestShutdown is the server stopping with a call in flight. The call ends
// at once, rather than holding the shutdown up until the device answers,
// and what the server holds is released.
func TestShutdown(t *testing.T) {
	b := newBench(t, testutil.Options{})
	srv := b.server()
	s := run(t, srv)
	cs := s.connect("")

	var off execData
	ask(t, cs, "exec", map[string]any{"command": silentCommand(), "shell": shell(), "wait_s": 0}).into(t, &off)
	var fw forwardData
	ask(t, cs, "forward", map[string]any{"forwards": []string{strconv.Itoa(echoServer(t))}}).into(t, &fw)

	// A long poll that the device will not answer for a minute.
	polled := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "task_output", Arguments: map[string]any{
			"task_id": off.TaskID, "stream": "stderr", "wait_s": 60,
		}})
		if err == nil && res.IsError {
			// The call was ended and said so before the connection was
			// closed; which of the two the client sees is a race.
			err = errors.New("the tool failed")
		}
		polled <- err
	}()
	time.Sleep(time.Second) // let the poll reach the device

	began := time.Now()
	err := s.stop()
	if took := time.Since(began); took > 10*time.Second {
		t.Fatalf("stopping took %v: the long poll held it up", took)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Serve returned %v, want the context's error", err)
	}
	select {
	case err := <-polled:
		if err == nil {
			t.Error("the client's long poll came back with a result after the server stopped")
		}
	case <-time.After(10 * time.Second):
		t.Error("the client's long poll did not end with the server")
	}

	// The forward no longer listens, and the connections are closed.
	if conn, err := net.Dial("tcp", fw.Forwards[0].LocalAddr); err == nil {
		conn.Close()
		t.Errorf("the forward at %s still listens", fw.Forwards[0].LocalAddr)
	}
	if _, err := state(t, srv).pool.Session(context.Background(), "bench-01"); client.AsError(err).Code != client.ErrCanceled {
		t.Errorf("a stopped server still connects: %v", err)
	}

	// Only protocol frames reached stdout: the diagnostics, which were
	// written, are not among them.
	assertOnlyFrames(t, s.stdout.String())
	if strings.Contains(s.stdout.String(), "LOGF-MARKER") {
		t.Error("diagnostics reached stdout")
	}
	if !strings.Contains(b.logs.String(), "LOGF-MARKER") {
		t.Error("nothing was logged, so the check above tested nothing")
	}
}

// TestNoAddresses is the rule about credentials. The tailcat addresses that
// reach a device through a relay hold its pre-shared key, and no part of
// them is in anything a tool returns.
func TestNoAddresses(t *testing.T) {
	b := newBench(t, testutil.Options{WANRelay: true})
	stored, err := b.client.Device("bench-01")
	if err != nil {
		t.Fatal(err)
	}
	// What the device says of itself now, which need not be what the
	// registry remembers.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sess, err := b.client.Connect(ctx, "bench-01", client.ConnectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	reported, err := sess.Info(ctx)
	sess.Close()
	if err != nil {
		t.Fatal(err)
	}
	if stored.WANAddr == "" || stored.LANAddr == "" || reported.Tunnel.WANAddr == "" || reported.Tunnel.LANAddr == "" {
		t.Fatalf("the test device has no addresses to keep out: stored %+v", stored)
	}

	// What must not leak: each address whole; the beginning of it, which is
	// all an unreachable error used to tell; and any stretch of its first
	// 120 characters, which hold the node key, the disco key and the
	// pre-shared key. The relay details after them are public, and
	// device_info tells them on purpose.
	var secrets []string
	for _, addr := range []string{stored.WANAddr, stored.LANAddr, reported.Tunnel.WANAddr, reported.Tunnel.LANAddr} {
		secrets = append(secrets, addr, addr[:10])
		for i := 0; i+24 <= 120 && i+24 <= len(addr); i += 24 {
			secrets = append(secrets, addr[i:i+24])
		}
	}
	check := func(what string, r reply) {
		t.Helper()
		js, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range secrets {
			if strings.Contains(string(js), secret) {
				t.Errorf("%s told a device's tunnel address: %q is in\n%s", what, secret, js)
			}
		}
	}

	s := run(t, b.server())
	cs := s.connect("")
	for _, tc := range []struct {
		tool string
		args any
	}{
		{"list_devices", nil},
		{"device_info", nil},
		{"discover_devices", nil},
		{"exec", map[string]any{"command": "echo hi", "shell": shell()}},
		{"task_list", nil},
	} {
		check(tc.tool, ask(t, cs, tc.tool, tc.args))
	}
	// The device gone, every route is told, and none of them by an address.
	b.device.Agent.Close()
	gone := ask(t, cs, "exec", map[string]any{"command": "echo hi", "shell": shell()})
	gone.failure(t, client.ErrUnreachable)
	check("exec on a device that is gone", gone)
}
