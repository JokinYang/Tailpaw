package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"tailpaw/internal/protocol"
	"tailpaw/internal/sshserver"
)

type testKey struct {
	ssh.Signer
	pub ssh.PublicKey
}

func newKey(t *testing.T) testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{Signer: signer, pub: pk}
}

// startAgent runs an agent on the loopback interface until the test ends,
// and returns once both of its listeners are up: SSH, and the control
// channel, which comes up after it.
//
// Nothing here listens on the other interfaces: an agent that does is on
// the LAN for as long as the test runs, and Windows asks about it with a
// firewall prompt for every new test binary.
func startAgent(t *testing.T, configure func(*Config)) *Agent {
	t.Helper()
	cfg := Config{DataDir: t.TempDir(), Name: "bench-01", Version: "0.1.0-test", SSHBind: "127.0.0.1:0", SSHPort: 0, DiscoverPort: -1}
	if configure != nil {
		configure(&cfg)
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	stopped := make(chan error, 1) // why Run came back, when it was not told to
	go func() {
		stopped <- a.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	// The file is what says the control channel is up; it is read from
	// disk, not out of the agent, which owns its fields.
	controlFile := filepath.Join(cfg.DataDir, ControlFile)
	deadline := time.Now().Add(10 * time.Second)
	for a.Addr() == nil || !fileExists(controlFile) {
		// An agent that gave up says why: that is worth more than ten
		// seconds of waiting for something that will not come.
		select {
		case err := <-stopped:
			t.Fatalf("the agent did not start: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the agent did not start listening")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return a
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// enroll registers a key with the agent and returns it.
func enroll(t *testing.T, a *Agent, name string) testKey {
	t.Helper()
	k := newKey(t)
	if _, err := a.clients.Add(k.pub, name, "test"); err != nil {
		t.Fatal(err)
	}
	return k
}

// dial connects with auth and opens the tailpaw subsystem.
func dial(t *testing.T, a *Agent, auth ssh.AuthMethod, user string) (*protocol.Conn, func()) {
	t.Helper()
	cc := &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{auth},
		HostKeyCallback: ssh.FixedHostKey(a.ssh.HostKey()), Timeout: 10 * time.Second,
	}
	client, err := ssh.Dial("tcp", a.Addr().String(), cc)
	if err != nil {
		t.Fatalf("connecting as %s: %v", user, err)
	}
	sess, err := client.NewSession()
	if err != nil {
		client.Close()
		t.Fatal(err)
	}
	if err := sess.RequestSubsystem(sshserver.TailpawSubsystem); err != nil {
		client.Close()
		t.Fatalf("opening the tailpaw subsystem: %v", err)
	}
	sc, err := protocol.SessionConn(sess)
	if err != nil {
		client.Close()
		t.Fatal(err)
	}
	conn := protocol.NewConn(sc)
	return conn, func() { conn.Close(); client.Close() } //nolint:errcheck
}

// rpc is a typed call that must succeed.
func rpc[Req, Res any](t *testing.T, conn *protocol.Conn, method string, req Req) Res {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	var res Res
	if err := conn.Call(ctx, method, req, &res); err != nil {
		t.Fatalf("%s: %v", method, err)
	}
	return res
}

// code is the application error code of a call that must fail.
func code(t *testing.T, conn *protocol.Conn, method string, req any) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	var res json.RawMessage
	err := conn.Call(ctx, method, req, &res)
	var rpcErr *protocol.Error
	if !errors.As(err, &rpcErr) {
		t.Fatalf("%s: error = %v, want a protocol error", method, err)
	}
	return rpcErr.Code
}

func codeAuth(code string) ssh.AuthMethod {
	return ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
		return []string{code}, nil
	})
}

func cmd(windows, unix string) string {
	if runtime.GOOS == "windows" {
		return windows
	}
	return unix
}

func TestPingAndDeviceInfo(t *testing.T) {
	a := startAgent(t, nil)
	conn, closeConn := dial(t, a, ssh.PublicKeys(enroll(t, a, "laptop")), "alice")
	defer closeConn()

	ping := rpc[protocol.PingRequest, protocol.PingResult](t, conn, protocol.MethodPing, protocol.PingRequest{})
	if ping.Protocol != protocol.Version || ping.Version != "0.1.0-test" || ping.ServerTime.IsZero() {
		t.Errorf("ping = %+v", ping)
	}
	info := rpc[protocol.DeviceInfoRequest, protocol.DeviceInfo](t, conn, protocol.MethodDeviceInfo, protocol.DeviceInfoRequest{})
	if info.Name != "bench-01" || info.PairedAs != "laptop" || info.HostKey != a.HostKeyFingerprint() {
		t.Errorf("device info = %+v", info)
	}
	if info.OS != runtime.GOOS || info.Arch != runtime.GOARCH || info.User == "" || info.Home == "" || info.Hostname == "" {
		t.Errorf("device info = %+v", info)
	}
	if info.Shells.Default == "" || len(info.Shells.Available) == 0 || info.Shells.Available[0] != info.Shells.Default {
		t.Errorf("shells = %+v", info.Shells)
	}
	if info.LAN.SSHPort != a.sshPort() {
		t.Errorf("LAN = %+v, want ssh port %d", info.LAN, a.sshPort())
	}
	if info.LAN.LANMode != protocol.LANModeDirect || info.Tunnel.WANAddr != "" || info.Tunnel.WANReady {
		t.Errorf("reachability = LAN %+v, tunnel %+v", info.LAN, info.Tunnel)
	}
	if info.Limits.MaxRunning == 0 || info.Limits.DefaultTimeoutS == 0 || info.Limits.MaxInlineBytes != DefaultInlineBytes {
		t.Errorf("limits = %+v", info.Limits)
	}
	// What a forwarded port reaches is said before anyone tries to reach
	// a development server on the device's LAN address with it.
	if !info.Forwarding.LoopbackOnly || !strings.Contains(info.Forwarding.Note, "0.0.0.0") {
		t.Errorf("forwarding = %+v, want the loopback only, and a note on what to do about a server on a LAN address", info.Forwarding)
	}
	if runtime.GOOS == "windows" && info.CodePage.OEM == 0 {
		t.Errorf("code pages = %+v", info.CodePage)
	}
}

func TestTasksOverTheSubsystem(t *testing.T) {
	a := startAgent(t, nil)
	conn, closeConn := dial(t, a, ssh.PublicKeys(enroll(t, a, "laptop")), "alice")
	defer closeConn()

	// A command that finishes within the wait comes back whole, in one
	// round trip.
	started := rpc[protocol.TaskStartRequest, protocol.TaskStartResult](t, conn, protocol.MethodTaskStart, protocol.TaskStartRequest{
		Command: cmd(`echo out-line& echo err-line 1>&2& exit 3`, "echo out-line; echo err-line 1>&2; exit 3"), Shell: cmdShell(), WaitS: 10,
	})
	if started.Task.Status != protocol.StatusFinished || started.Task.Outcome != protocol.OutcomeError || started.Task.ExitCode == nil || *started.Task.ExitCode != 3 {
		t.Fatalf("task = %+v", started.Task)
	}
	if started.Output == nil || !strings.Contains(string(started.Output.Stdout.Data), "out-line") || !strings.Contains(string(started.Output.Stderr.Data), "err-line") {
		t.Fatalf("inline output = %+v", started.Output)
	}
	if started.Output.Stdout.Truncated || started.Output.Stdout.Total == 0 || started.Task.FinishedAt.IsZero() {
		t.Errorf("inline output = %+v", started.Output)
	}

	// One that does not finish in time is handed off, not killed.
	bg := rpc[protocol.TaskStartRequest, protocol.TaskStartResult](t, conn, protocol.MethodTaskStart, protocol.TaskStartRequest{
		Command: cmd(`ping -n 6 127.0.0.1 >nul& echo late`, "sleep 3; echo late"), Shell: cmdShell(), WaitS: 0.2,
	})
	if bg.Task.Status != protocol.StatusRunning || bg.Output != nil || !bg.Task.FinishedAt.IsZero() {
		t.Fatalf("handed-off task = %+v", bg)
	}
	id := bg.Task.ID

	// It can be followed and then killed, and it stays listed.
	if got := rpc[protocol.TaskGetRequest, protocol.TaskInfo](t, conn, protocol.MethodTaskGet, protocol.TaskGetRequest{ID: id}); got.Status != protocol.StatusRunning {
		t.Errorf("task.get = %+v", got)
	}
	killed := rpc[protocol.TaskKillRequest, protocol.TaskInfo](t, conn, protocol.MethodTaskKill, protocol.TaskKillRequest{ID: id})
	if killed.Outcome != protocol.OutcomeKilled || killed.ExitCode != nil {
		t.Errorf("killed task = %+v", killed)
	}
	list := rpc[protocol.TaskListRequest, protocol.TaskListResult](t, conn, protocol.MethodTaskList, protocol.TaskListRequest{})
	if len(list.Tasks) != 2 || list.Tasks[0].ID != id || list.Tasks[0].Outcome != protocol.OutcomeKilled {
		t.Errorf("task.list = %+v", list)
	}

	// Output is read by offset, in bounded pieces that join up.
	var out []byte
	for off := int64(0); ; {
		res := rpc[protocol.TaskOutputRequest, protocol.TaskOutputResult](t, conn, protocol.MethodTaskOutput,
			protocol.TaskOutputRequest{ID: started.Task.ID, Stream: protocol.StreamStdout, Offset: off, MaxBytes: 4})
		if res.Start != off || len(res.Data) > 4 {
			t.Fatalf("output piece = start %d (asked %d), %d bytes", res.Start, off, len(res.Data))
		}
		out = append(out, res.Data...)
		off = res.Next
		if res.EOF {
			break
		}
	}
	if !strings.Contains(string(out), "out-line") {
		t.Errorf("read back %q", out)
	}

	// Errors carry their codes.
	for name, tc := range map[string]struct {
		method string
		req    any
		want   int
	}{
		"unknown task":        {protocol.MethodTaskGet, protocol.TaskGetRequest{ID: "nope"}, protocol.CodeTaskNotFound},
		"unknown shell":       {protocol.MethodTaskStart, protocol.TaskStartRequest{Command: "echo x", Shell: "csh"}, protocol.CodeInvalidParams},
		"tty of a piped task": {protocol.MethodTaskOutput, protocol.TaskOutputRequest{ID: started.Task.ID, Stream: protocol.StreamTTY}, protocol.CodeInvalidParams},
		"no stdin":            {protocol.MethodTaskWrite, protocol.TaskWriteRequest{ID: started.Task.ID, Data: []byte("x")}, protocol.CodeInvalidParams},
		"negative wait":       {protocol.MethodTaskGet, protocol.TaskGetRequest{ID: id, WaitS: -1}, protocol.CodeInvalidParams},
		"resize without tty":  {protocol.MethodTaskResize, protocol.TaskResizeRequest{ID: id, Cols: 80, Rows: 24}, protocol.CodeUnsupported},
	} {
		if got := code(t, conn, tc.method, tc.req); got != tc.want {
			t.Errorf("%s: code %d, want %d", name, got, tc.want)
		}
	}

	// A finished task can be removed.
	rpc[protocol.TaskRemoveRequest, json.RawMessage](t, conn, protocol.MethodTaskRemove, protocol.TaskRemoveRequest{ID: started.Task.ID})
	if got := code(t, conn, protocol.MethodTaskGet, protocol.TaskGetRequest{ID: started.Task.ID}); got != protocol.CodeTaskNotFound {
		t.Errorf("a removed task is still found: code %d", got)
	}
}

func TestTruncatedInlineOutputAndPagedLongOutput(t *testing.T) {
	a := startAgent(t, nil)
	conn, closeConn := dial(t, a, ssh.PublicKeys(enroll(t, a, "laptop")), "alice")
	defer closeConn()

	req := protocol.TaskStartRequest{
		Command: `head -c 5000 /dev/zero | tr '\0' x; printf 'y%.0s' $(seq 50)`, WaitS: 10, InlineBytes: 1000,
	}
	if runtime.GOOS == "windows" {
		req.Shell, req.Command = "pwsh", "[Console]::Out.Write('x' * 5000); [Console]::Out.Write('y' * 50)"
	}
	res := rpc[protocol.TaskStartRequest, protocol.TaskStartResult](t, conn, protocol.MethodTaskStart, req)
	if res.Output == nil || !res.Output.Stdout.Truncated || res.Output.Stdout.Total != 5050 || len(res.Output.Stdout.Data) != 1000 {
		t.Fatalf("truncated inline output = %+v", res.Output)
	}
	if string(res.Output.Stdout.Data)[:500] != strings.Repeat("x", 500) || string(res.Output.Stdout.Data)[950:] != strings.Repeat("y", 50) {
		t.Error("the inline output is not head and tail")
	}

	// Long output is paged through task.output in bounded pieces.
	task := rpc[protocol.TaskStartRequest, protocol.TaskStartResult](t, conn, protocol.MethodTaskStart, protocol.TaskStartRequest{
		Command: cmd(`powershell -NoProfile -Command "[Console]::Out.Write('z' * 300000)"`, `head -c 300000 /dev/zero | tr '\0' z`), WaitS: 20,
	})
	if task.Task.StdoutBytes != 300000 {
		t.Fatalf("task = %+v", task.Task)
	}
	var total int64
	for off := int64(0); ; {
		page := rpc[protocol.TaskOutputRequest, protocol.TaskOutputResult](t, conn, protocol.MethodTaskOutput,
			protocol.TaskOutputRequest{ID: task.Task.ID, Stream: protocol.StreamStdout, Offset: off})
		if page.Start != off || strings.Trim(string(page.Data), "z") != "" {
			t.Fatalf("page at %d = start %d, %d bytes", off, page.Start, len(page.Data))
		}
		total += int64(len(page.Data))
		off = page.Next
		if page.EOF {
			break
		}
	}
	if total != 300000 {
		t.Errorf("paged %d bytes in all, want 300000", total)
	}
}

func TestEnrollmentAndPairing(t *testing.T) {
	a := startAgent(t, nil)
	laptop := enroll(t, a, "laptop")
	conn, closeConn := dial(t, a, ssh.PublicKeys(laptop), "alice")
	defer closeConn()

	// An enrolled key may not enroll another one.
	if got := code(t, conn, protocol.MethodDeviceEnroll, protocol.DeviceEnrollRequest{Name: "x", PublicKey: "ssh-ed25519 AAAA x"}); got != protocol.CodeForbidden {
		t.Errorf("device.enroll from an enrolled session: code %d", got)
	}
	for _, minutes := range []int{0, 61} {
		if got := code(t, conn, protocol.MethodDevicePairOpen, protocol.PairOpenRequest{Minutes: minutes}); got != protocol.CodeInvalidParams {
			t.Errorf("device.pair_open for %d minutes: code %d", minutes, got)
		}
	}
	window := rpc[protocol.PairOpenRequest, protocol.PairOpenResult](t, conn, protocol.MethodDevicePairOpen, protocol.PairOpenRequest{Minutes: 10})
	if time.Until(window.ExpiresAt) <= 0 {
		t.Errorf("window = %+v", window)
	}

	// With a window open, a LAN client authenticates with the code and
	// enrolls its key. The code itself is handed out by the store, which
	// is what `tailpaw agent pair` reads.
	codeStr, _ := a.clients.OpenPairing(10*time.Minute, 5*time.Minute)
	newcomer := newKey(t)
	nconn, closeNew := dial(t, a, codeAuth(codeStr), "new-laptop")
	enrolled := rpc[protocol.DeviceEnrollRequest, protocol.DeviceEnrollResult](t, nconn, protocol.MethodDeviceEnroll,
		protocol.DeviceEnrollRequest{Name: "new-laptop", PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(newcomer.pub)))})
	closeNew()
	if enrolled.HostKey != a.HostKeyFingerprint() {
		t.Errorf("enroll result = %+v", enrolled)
	}

	// A bad name is refused.
	codeStr, _ = a.clients.OpenPairing(10*time.Minute, 5*time.Minute)
	bconn, closeBad := dial(t, a, codeAuth(codeStr), "x")
	if got := code(t, bconn, protocol.MethodDeviceEnroll, protocol.DeviceEnrollRequest{Name: "bad name!", PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(newcomer.pub)))}); got != protocol.CodeInvalidParams {
		t.Errorf("enrolling with a bad name: code %d", got)
	}
	closeBad()

	// The newcomer can now log in with its key.
	kconn, closeK := dial(t, a, ssh.PublicKeys(newcomer), "new-laptop")
	defer closeK()
	info := rpc[protocol.DeviceInfoRequest, protocol.DeviceInfo](t, kconn, protocol.MethodDeviceInfo, protocol.DeviceInfoRequest{})
	if info.PairedAs != "new-laptop" {
		t.Errorf("paired as %q", info.PairedAs)
	}
	if c, ok := a.clients.ByFingerprint(ssh.FingerprintSHA256(newcomer.pub)); !ok || c.Via != "pairing" {
		t.Errorf("enrolled client = %+v, %v", c, ok)
	}
}
