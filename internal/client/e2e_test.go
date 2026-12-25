package client_test

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"

	"fmt"

	"tailpaw/internal/agent"
	"tailpaw/internal/client"
	"tailpaw/internal/protocol"
	"tailpaw/internal/registry"
	"tailpaw/internal/testutil"
)

// These tests run a real agent, with its relay and its discovery
// responder, on the loopback interface; see package testutil.

func TestMain(m *testing.M) { testutil.Main(m) }

// command picks a command line in the syntax of the shell the tests use:
// cmd.exe on Windows, the default shell elsewhere.
func command(windows, unix string) string {
	if runtime.GOOS == "windows" {
		return windows
	}
	return unix
}

// shell is the shell the tests write commands for: cmd.exe on Windows,
// where its syntax is the simplest to predict, and the default elsewhere.
func shell() string {
	if runtime.GOOS == "windows" {
		return "cmd"
	}
	return ""
}

// within returns a context that ends after d, and a cancel for it.
func within(t *testing.T, d time.Duration) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx, cancel
}

// everyDevice is a device reachable by all three routes, found by discovery.
func everyDevice(t *testing.T) *testutil.Device {
	t.Helper()
	return testutil.StartDevice(t, testutil.Options{Name: "bench-01", SSH: true, Relay: true, WANRelay: true, Discovery: true})
}

func TestPairOverLAN(t *testing.T) {
	ctx, _ := within(t, 60*time.Second)
	device := everyDevice(t)
	c := testutil.NewClient(t, device)
	if c.Fingerprint() == device.HostKey() {
		t.Fatal("the local key and the device's host key are the same")
	}

	// Before pairing, the device is found but not known, and cannot be
	// reached: nothing in the registry names it.
	if _, err := c.Connect(ctx, "bench-01", client.ConnectOptions{}); err == nil || client.AsError(err).Code != client.ErrDeviceNotFound {
		t.Fatalf("connecting to an unpaired device: %v", err)
	}
	found := testutil.Find(t, c, device)
	switch d := found.Device; {
	case d.ID == "" || d.HK != device.HostKey() || d.Name != "bench-01":
		t.Errorf("announce = %+v", d)
	case d.SSH == 0 || d.DERP == 0 || d.STUN == 0 || len(d.DERPCert) != 64:
		t.Errorf("announce's ports and pin = %+v", d)
	case d.LANMode != protocol.LANModeBoth:
		t.Errorf("LAN mode = %q, want both", d.LANMode)
	case d.Pairing || d.Known || found.PairedAs != "":
		t.Errorf("announce before pairing = %+v, paired as %q", d, found.PairedAs)
	case found.Source.Addr().String() != "127.0.0.1" || found.Source.Port() != uint16(device.DiscoverPort()):
		t.Errorf("announce came from %s", found.Source)
	}
	if _, err := c.PairLAN(ctx, found, "000000", "laptop"); client.AsError(err).Code != client.ErrPairingRequired {
		t.Fatalf("pairing with no window open: %v", err)
	}

	// With a window open, the device is accepting pairings, and asks its
	// console about the key before it enrolls it.
	code, console := device.OpenPairing(false)
	found = testutil.Find(t, c, device)
	if !found.Device.Pairing {
		t.Fatalf("the device does not announce the open window: %+v", found.Device)
	}
	if _, err := c.PairLAN(ctx, found, "000000", "laptop"); client.AsError(err).Code != client.ErrAuthFailed {
		t.Fatalf("a wrong code: %v", err)
	}
	type enrolled struct {
		d   registry.Device
		err error
	}
	paired := make(chan enrolled, 1)
	go func() {
		d, err := c.PairLAN(ctx, found, code, "laptop")
		paired <- enrolled{d, err}
	}()
	select {
	case req := <-console.C:
		if req.Fingerprint != c.Fingerprint() || req.Name != "laptop" || req.Remote == "" {
			t.Errorf("the device asked about %+v; the client's key is %s", req, c.Fingerprint())
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the device enrolled the key without asking its console")
	}
	got := <-paired
	if got.err != nil {
		t.Fatalf("pairing: %v", got.err)
	}
	d := got.d
	switch {
	case d.Name != "bench-01" || d.ID != found.Device.ID || d.HostKey != device.HostKey():
		t.Errorf("paired device = %+v", d)
	case len(d.LANIPs) != 1 || d.LANIPs[0] != "127.0.0.1":
		t.Errorf("LAN addresses after pairing = %v", d.LANIPs)
	case d.WANAddr == "" || d.LANAddr == "" || d.SSHPort == 0 || d.DERPPort != found.Device.DERP || d.DERPCert != found.Device.DERPCert:
		t.Errorf("addresses after pairing = %+v", d)
	case d.Hostname == "":
		t.Errorf("the device's host name was not learned: %+v", d)
	}
	// The code worked once.
	found = testutil.Find(t, c, device)
	if found.Device.Known != true || found.PairedAs != "bench-01" {
		t.Errorf("announce after pairing = %+v, paired as %q", found.Device, found.PairedAs)
	}
	if _, err := c.PairLAN(ctx, found, code, "again"); client.AsError(err).Code != client.ErrAuthFailed {
		t.Errorf("the code worked a second time: %v", err)
	}

	// Every route reaches the device now, and each says which one it was.
	for _, tc := range []struct {
		opt  client.ConnectOptions
		want registry.Path
	}{
		{client.ConnectOptions{}, registry.PathLANDirect}, // the LAN wins the race at home
		{client.ConnectOptions{Paths: []registry.Path{registry.PathTunnelLAN}}, registry.PathTunnelLAN},
		{client.ConnectOptions{Paths: []registry.Path{registry.PathTunnelWAN}}, registry.PathTunnelWAN},
		{client.ConnectOptions{Offline: true}, registry.PathLANDirect},
	} {
		s, err := c.Connect(ctx, "bench-01", tc.opt)
		if err != nil {
			t.Fatalf("connect with %+v: %v", tc.opt, err)
		}
		info, err := s.Info(ctx)
		s.Close()
		if err != nil {
			t.Fatalf("info over %s: %v", tc.want, err)
		}
		if s.Path() != tc.want {
			t.Errorf("connect with %+v went over %s, want %s", tc.opt, s.Path(), tc.want)
		}
		if info.PairedAs != "laptop" || info.Name != "bench-01" || info.LAN.LANMode != protocol.LANModeBoth || !info.Tunnel.WANReady || !info.Tunnel.LANReady {
			t.Errorf("info over %s = name %q, paired as %q, LAN %+v, tunnel %+v", tc.want, info.Name, info.PairedAs, info.LAN, info.Tunnel)
		}
	}
	// The last route that worked is remembered.
	if d, _ := c.Device("bench-01"); d.LastPath != registry.PathLANDirect || d.LastOK.IsZero() {
		t.Errorf("after contact: last path %q at %v", d.LastPath, d.LastOK)
	}

	// A route that is ruled out is not tried, and saying so is the error.
	_, err := c.Connect(ctx, "bench-01", client.ConnectOptions{Offline: true, Paths: []registry.Path{registry.PathTunnelWAN}})
	if e := client.AsError(err); e.Code != client.ErrUnreachable || e.Hint == "" {
		t.Errorf("connect with every route ruled out: %+v", e)
	}

	// Once the device revokes the key, it is refused, and no route can
	// change that, the tunnels included: this tool still holds the pairing
	// string, and the device does not go back to enrolling whoever arrives
	// with it just because its last client was revoked. Nor does the
	// pairing window, still open, let it in: through a tunnel an unknown key
	// needs the device's yes, and the console says no. The error says it
	// was refused rather than that the device is away.
	device.Revoke("laptop")
	refusals := make(chan string, 8)
	device.OpenPairingAnswering(func(req agent.ControlConfirmRequest) bool {
		refusals <- req.Fingerprint
		return false
	})
	for _, path := range []registry.Path{registry.PathLANDirect, registry.PathTunnelLAN, registry.PathTunnelWAN} {
		_, err = c.Connect(ctx, "bench-01", client.ConnectOptions{Paths: []registry.Path{path}})
		e := client.AsError(err)
		if e == nil {
			t.Fatalf("over %s: the revoked key got in", path)
		}
		if e.Code != client.ErrAuthFailed || e.Retryable || !strings.Contains(e.Hint, "agent pair") {
			t.Errorf("over %s, with a revoked key: %+v", path, e)
		}
	}
	if len(refusals) != 2 {
		t.Errorf("the device asked about %d keys through tunnels, want 2 (LAN relay and public relay)", len(refusals))
	}
	for len(refusals) > 0 {
		if fp := <-refusals; fp != c.Fingerprint() {
			t.Errorf("the device asked about %s, not the revoked client's key", fp)
		}
	}
	if clients := device.Clients(); len(clients) != 0 {
		t.Errorf("the revoked client is still on the device: %+v", clients)
	}
	// The race over every route reports the refusal too.
	_, err = c.Connect(ctx, "bench-01", client.ConnectOptions{})
	if e := client.AsError(err); e == nil || e.Code != client.ErrAuthFailed {
		t.Errorf("with a revoked key: %v", err)
	} else if attempts, ok := e.Detail.([]client.Attempt); !ok || len(attempts) == 0 {
		t.Errorf("the error does not say what the routes came to: %+v", e.Detail)
	} else {
		// The device lists every address it has, and the test's agent
		// listens on one of them: the routes through the others went
		// unanswered, which is reported along with the refusals.
		refused := 0
		for _, a := range attempts {
			// A tunnel route's address is a credential, and says so by
			// being left out; a LAN address is one.
			if has := a.Address != ""; has != (a.Path == "lan-direct") {
				t.Errorf("attempt = %+v", a)
			}
			if a.Code == client.ErrAuthFailed {
				refused++
			}
		}
		if refused == 0 {
			t.Errorf("no route reports the refusal: %+v", attempts)
		}
	}
	// Starting the device over is its own, explicit step. After it, a key
	// through a tunnel is enrolled as on the device's first day.
	device.ResetPairing()
	s, err := c.Connect(ctx, "bench-01", client.ConnectOptions{Paths: []registry.Path{registry.PathTunnelWAN}})
	if err != nil {
		t.Fatalf("after the reset: %v", err)
	}
	s.Close()
	if who := device.Clients(); len(who) != 1 || who[0].Name != c.Name() {
		t.Errorf("after the reset the device enrolled %+v", who)
	}
}

// TestPairingString is pairing from anywhere: the string carries the
// device's identity and public relay, and nothing on this side knows where
// the device is. The device has no client yet, and a key that reaches it
// through a tunnel is enrolled: reaching it at all proves the key's holder
// had the pairing string.
func TestPairingString(t *testing.T) {
	ctx, _ := within(t, 90*time.Second)
	device := everyDevice(t)
	s := device.PairingString()
	if !strings.HasPrefix(s, "tailpaw://v1?n=bench-01&a=") {
		t.Fatalf("pairing string = %q", s)
	}
	c := testutil.NewClient(t, device)
	d, err := c.AddDevice(s)
	if err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	if d.ID == "" || d.WANAddr == "" || d.LANAddr != "" || len(d.LANIPs) != 0 || d.DERPPort == 0 || d.DERPCert == "" {
		t.Errorf("a device added from its pairing string = %+v", d)
	}

	// Only the public relay is a route so far, and it is enough.
	sess, err := c.Connect(ctx, "bench-01", client.ConnectOptions{})
	if err != nil {
		t.Fatalf("connect from a pairing string: %v", err)
	}
	if sess.Path() != registry.PathTunnelWAN {
		t.Errorf("the first connection went over %s, want the public relay", sess.Path())
	}
	sess.Close()
	// The tunnel enrolled this tool's key under this computer's name.
	who := c.Name()
	if clients := device.Clients(); len(clients) != 1 || clients[0].Name != who || clients[0].Via != "tunnel" {
		t.Errorf("enrolled = %+v, want one client called %q", clients, who)
	}

	// The device told where it is, and discovery heard it: the LAN routes
	// are known now, without pairing again.
	testutil.Find(t, c, device)
	if d, _ := c.Device("bench-01"); len(d.LANIPs) == 0 {
		t.Fatalf("the device's LAN address was not learned: %+v", d)
	}
	for _, want := range []registry.Path{registry.PathTunnelLAN, registry.PathLANDirect} {
		s, err := c.Connect(ctx, "bench-01", client.ConnectOptions{Paths: []registry.Path{want}})
		if err != nil {
			t.Fatalf("connect over %s: %v", want, err)
		}
		if s.Path() != want {
			t.Errorf("went over %s, want %s", s.Path(), want)
		}
		s.Close()
	}
}

// TestExecHandoff is the promise exec makes: a command that does not
// finish in time is handed off, not killed and not started again, and it
// can be followed from another connection.
func TestExecHandoff(t *testing.T) {
	ctx, _ := within(t, 120*time.Second)
	device := everyDevice(t)
	c := testutil.NewClient(t, device)
	code, _ := device.OpenPairing(true)
	if _, err := c.PairLAN(ctx, testutil.Find(t, c, device), code, "laptop"); err != nil {
		t.Fatalf("pairing: %v", err)
	}

	// A command that finishes comes back whole.
	res, err := func() (client.ExecResult, error) {
		s, err := c.Connect(ctx, "bench-01", client.ConnectOptions{})
		if err != nil {
			return client.ExecResult{}, err
		}
		defer s.Close()
		return s.Exec(ctx, command(`echo out-line& echo err-line 1>&2& exit 3`, "echo out-line; echo err-line 1>&2; exit 3"), client.ExecOptions{Shell: shell()})
	}()
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != protocol.OutcomeError || res.ExitCode == nil || *res.ExitCode != 3 || res.Handoff ||
		!strings.Contains(res.Stdout.Text, "out-line") || !strings.Contains(res.Stderr.Text, "err-line") {
		t.Fatalf("exec = %+v", res)
	}

	// One that does not finish within the wait is handed off with what it
	// wrote so far and the offsets to read on from.
	res, err = func() (client.ExecResult, error) {
		s, err := c.Connect(ctx, "bench-01", client.ConnectOptions{})
		if err != nil {
			return client.ExecResult{}, err
		}
		defer s.Close()
		return s.Exec(ctx, command(`echo start& ping -n 4 127.0.0.1 >nul& echo end`, "echo start; sleep 3; echo end"),
			client.ExecOptions{Shell: shell(), Wait: 1500 * time.Millisecond})
	}()
	if err != nil {
		t.Fatal(err)
	}
	if !res.Handoff || res.Outcome != client.OutcomeHandoff || res.TaskID == "" || res.Task.Status != protocol.StatusRunning || res.ExitCode != nil {
		t.Fatalf("a handed-off command = %+v", res)
	}
	if !strings.Contains(res.Stdout.Text, "start") || strings.Contains(res.Stdout.Text, "end") || res.StdoutNext == 0 || res.DurationMS < 1000 {
		t.Errorf("what the handed-off command wrote so far = %+v", res)
	}
	id := res.TaskID

	// From a new connection: the task is there, still running, and its
	// output is read on from the offset.
	s, err := c.Connect(ctx, "bench-01", client.ConnectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	info, err := s.TaskGet(ctx, id, 0)
	if err != nil || info.Status != protocol.StatusRunning || info.Command == "" {
		t.Fatalf("the handed-off task = %+v, %v", info, err)
	}
	page, err := s.TaskOutput(ctx, id, protocol.StreamStdout, res.StdoutNext, 0, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if page.Reset || page.Start != res.StdoutNext || !strings.Contains(string(page.Data), "end") {
		t.Fatalf("output from %d = %+v (%q)", res.StdoutNext, page, page.Data)
	}
	info, err = s.TaskGet(ctx, id, 10*time.Second)
	if err != nil || info.Status != protocol.StatusFinished || info.Outcome != protocol.OutcomeSuccess || info.ExitCode == nil || *info.ExitCode != 0 {
		t.Fatalf("the finished task = %+v, %v", info, err)
	}
	list, err := s.TaskList(ctx)
	if err != nil || len(list) != 2 || list[0].ID != id {
		t.Errorf("tasks = %+v, %v", list, err)
	}
	// It is forgotten on request.
	if err := s.TaskRemove(ctx, id); err != nil {
		t.Errorf("removing a finished task: %v", err)
	}
	if _, err := s.TaskGet(ctx, id, 0); client.AsError(err).Code != client.ErrRemote || !strings.Contains(err.Error(), "no task") {
		t.Errorf("a removed task: %v", err)
	}
}

// TestHostKeyMismatch is the one failure that must never be worked
// around: something answering with another host key than the one paired.
func TestHostKeyMismatch(t *testing.T) {
	ctx, _ := within(t, 60*time.Second)
	device := everyDevice(t)
	c := testutil.NewClient(t, device)
	code, _ := device.OpenPairing(true)
	if _, err := c.PairLAN(ctx, testutil.Find(t, c, device), code, "laptop"); err != nil {
		t.Fatalf("pairing: %v", err)
	}
	d, _ := c.Device("bench-01")
	d.HostKey = "SHA256:" + strings.Repeat("Z", 43)
	if err := c.StoreDevice(d); err != nil {
		t.Fatal(err)
	}
	// Every route answers, and every one of them with the wrong key.
	for _, path := range []registry.Path{registry.PathLANDirect, registry.PathTunnelLAN, registry.PathTunnelWAN} {
		_, err := c.Connect(ctx, "bench-01", client.ConnectOptions{Paths: []registry.Path{path}})
		e := client.AsError(err)
		if e.Code != client.ErrHostKeyMismatch || e.Retryable || e.Hint == "" {
			t.Errorf("over %s: %+v", path, e)
		}
	}
}

// TestRefusedEnrollment is the device saying no: a key that presents the
// code and is not approved on the device's console gets nothing, and the
// refusal is named as such rather than left to a timeout.
func TestRefusedEnrollment(t *testing.T) {
	ctx, _ := within(t, 60*time.Second)
	device := testutil.StartDevice(t, testutil.Options{Name: "bench-01", SSH: true, Discovery: true})
	c := testutil.NewClient(t, device)

	asked := make(chan string, 1)
	code := device.OpenPairingAnswering(func(req agent.ControlConfirmRequest) bool {
		asked <- req.Fingerprint
		return false
	})
	found := testutil.Find(t, c, device)
	_, err := c.PairLAN(ctx, found, code, "laptop")
	if e := client.AsError(err); e.Code != client.ErrRemote || !strings.Contains(e.Message, "did not approve") {
		t.Errorf("a key the device refused: %+v", e)
	}
	select {
	case fp := <-asked:
		if fp != c.Fingerprint() {
			t.Errorf("the device asked about %s, not the client's key", fp)
		}
	default:
		t.Error("the device refused without being asked")
	}
	if clients := device.Clients(); len(clients) != 0 {
		t.Errorf("a refused key was enrolled: %+v", clients)
	}
	if _, err := c.Device("bench-01"); client.AsError(err).Code != client.ErrDeviceNotFound {
		t.Error("a device that refused the key was stored as paired")
	}
}

// TestPool is a long-lived process's sessions: one per device, reused
// until they end, and replaced when they do.
func TestPool(t *testing.T) {
	ctx, _ := within(t, 120*time.Second)
	device := everyDevice(t)
	c := testutil.NewClient(t, device)
	code, _ := device.OpenPairing(true)
	if _, err := c.PairLAN(ctx, testutil.Find(t, c, device), code, "laptop"); err != nil {
		t.Fatalf("pairing: %v", err)
	}
	pool := c.Pool(client.ConnectOptions{NoDiscover: true})
	defer pool.Close()

	// Several callers at once get one connection, not several.
	const callers = 6
	sessions := make(chan *client.Session, callers)
	errs := make(chan error, callers)
	for range callers {
		go func() {
			s, err := pool.Session(ctx, "bench-01")
			if err != nil {
				errs <- err
				return
			}
			sessions <- s
		}()
	}
	first := <-sessions
	for range callers - 1 {
		select {
		case s := <-sessions:
			if s != first {
				t.Errorf("a second connection was made for the same device")
			}
		case err := <-errs:
			t.Fatal(err)
		}
	}
	// The calls run side by side on it.
	done := make(chan error, callers)
	for range callers {
		go func() {
			done <- pool.Do(ctx, "bench-01", func(s *client.Session) error {
				res, err := s.Exec(ctx, command("echo hi", "echo hi"), client.ExecOptions{Shell: shell()})
				if err == nil && res.Outcome != protocol.OutcomeSuccess {
					err = fmt.Errorf("outcome %s", res.Outcome)
				}
				return err
			})
		}()
	}
	for range callers {
		if err := <-done; err != nil {
			t.Errorf("exec through the pool: %v", err)
		}
	}

	// A call that the connection ends under says that it is not known what
	// became of it, and the next one gets another session.
	err := pool.Do(ctx, "bench-01", func(s *client.Session) error {
		s.Close()
		_, err := s.Info(ctx)
		return err
	})
	if e := client.AsError(err); e == nil || e.Code != client.ErrUnreachable || !e.Retryable || !strings.Contains(e.Hint, "not known whether") {
		t.Errorf("a call whose connection ended: %+v", e)
	}

	// A session that ends is replaced by the next call.
	s, err := pool.Session(ctx, "bench-01")
	if err != nil || s == first || !s.Alive() {
		t.Fatalf("a replacement session: %v", err)
	}
	pool.Close()
	if _, err := pool.Session(ctx, "bench-01"); client.AsError(err).Code != client.ErrCanceled {
		t.Errorf("a closed pool: %v", err)
	}
}

// TestPairOverLANWithATakenName: a device gives a name to one client. A
// tool asking for a name that another key has there, as one does that lost
// its key and starts over, or two machines that share a host name, is
// enrolled under "name-2": the device says so in the enrollment, its key is
// recognized all the same, and the first client keeps its name. (Before,
// the pairing ended as auth_failed after the enrollment had succeeded: what
// the device called the key was compared with the name asked for.)
func TestPairOverLANWithATakenName(t *testing.T) {
	ctx, _ := within(t, 60*time.Second)
	device := everyDevice(t)
	first := testutil.NewClient(t, device)
	code, _ := device.OpenPairing(true)
	if _, err := first.PairLAN(ctx, testutil.Find(t, first, device), code, "laptop"); err != nil {
		t.Fatalf("the first pairing: %v", err)
	}

	// The first tool's key is lost, and it starts over: another key, and
	// the same name.
	second := testutil.NewClient(t, device)
	code, _ = device.OpenPairing(true)
	d, err := second.PairLAN(ctx, testutil.Find(t, second, device), code, "laptop")
	if err != nil {
		t.Fatalf("pairing with the name taken: %v", err)
	}
	if d.Name != "bench-01" || d.HostKey != device.HostKey() {
		t.Errorf("paired device = %+v", d)
	}
	for _, tc := range []struct {
		who  *client.Client
		name string
	}{{first, "laptop"}, {second, "laptop-2"}} {
		s, err := tc.who.Connect(ctx, "bench-01", client.ConnectOptions{})
		if err != nil {
			t.Fatalf("%s connecting: %v", tc.name, err)
		}
		info, err := s.Info(ctx)
		s.Close() //nolint:errcheck // done with it
		if err != nil || info.PairedAs != tc.name {
			t.Errorf("paired as %q (%v), want %q", info.PairedAs, err, tc.name)
		}
	}
}
