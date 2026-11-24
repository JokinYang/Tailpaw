package sshserver

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	gliderssh "github.com/tailscale/gliderssh"
	"golang.org/x/crypto/ssh"

	"tailpaw/internal/audit"
	"tailpaw/internal/clients"
	"tailpaw/internal/shellrun"
)

// testKey is a client key pair, enrolled or not.
type testKey struct {
	ssh.Signer
	priv ed25519.PrivateKey
}

func newTestKey(t *testing.T) testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating a key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	if len(pub) == 0 {
		t.Fatal("empty public key")
	}
	return testKey{Signer: signer, priv: priv}
}

// syncBuffer collects the audit log while the server writes to it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type testServer struct {
	t       *testing.T
	srv     *Server
	store   *clients.Store
	audit   *syncBuffer
	addr    string
	hostKey ssh.PublicKey
}

// newTestServer serves on the loopback interface, reached through origin.
func newTestServer(t *testing.T, origin Origin, configure func(*Options)) *testServer {
	t.Helper()
	hostKey, err := LoadOrGenerateHostKey("")
	if err != nil {
		t.Fatalf("host key: %v", err)
	}
	store, err := clients.Open("")
	if err != nil {
		t.Fatalf("clients store: %v", err)
	}
	buf := &syncBuffer{}
	opts := Options{HostKey: hostKey, Clients: store, Audit: audit.New(buf)}
	if runtime.GOOS == "windows" {
		// cmd.exe starts in a few tens of milliseconds; PowerShell has
		// a test of its own.
		opts.DefaultShell = shellrun.CMD
	}
	if configure != nil {
		configure(&opts)
	}
	srv, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	addr, err := srv.ListenAndServe(origin, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenAndServe: %v", err)
	}
	ts := &testServer{t: t, srv: srv, store: store, audit: buf, addr: addr.String(), hostKey: hostKey.PublicKey()}
	t.Cleanup(func() { srv.Close() })
	return ts
}

// enroll generates a key for name and enrolls it.
func (ts *testServer) enroll(name string) testKey {
	ts.t.Helper()
	k := newTestKey(ts.t)
	if _, err := ts.store.Add(k.PublicKey(), name, "test"); err != nil {
		ts.t.Fatalf("enrolling %s: %v", name, err)
	}
	return k
}

func (ts *testServer) config(auth ssh.AuthMethod, user string) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{auth},
		HostKeyCallback: ssh.FixedHostKey(ts.hostKey),
		Timeout:         10 * time.Second,
	}
}

func (ts *testServer) dial(t *testing.T, auth ssh.AuthMethod, user string) (*ssh.Client, error) {
	t.Helper()
	c, err := ssh.Dial("tcp", ts.addr, ts.config(auth, user))
	if err == nil {
		t.Cleanup(func() { c.Close() })
	}
	return c, err
}

func (ts *testServer) mustDial(t *testing.T, auth ssh.AuthMethod, user string) *ssh.Client {
	t.Helper()
	c, err := ts.dial(t, auth, user)
	if err != nil {
		t.Fatalf("connecting as %s: %v", user, err)
	}
	return c
}

// codeAuth answers every question with code.
func codeAuth(t *testing.T, code string) ssh.AuthMethod {
	t.Helper()
	return ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
		if len(questions) != 1 || echos[0] {
			t.Errorf("the server asked %q (echo %v), want one question that is not echoed", questions, echos)
		}
		return []string{code}, nil
	})
}

func (ts *testServer) events(t *testing.T) []audit.Event {
	t.Helper()
	var out []audit.Event
	for _, line := range strings.Split(strings.TrimSpace(ts.audit.String()), "\n") {
		if line == "" {
			continue
		}
		var e audit.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("audit line is not JSON: %v: %s", err, line)
		}
		out = append(out, e)
	}
	return out
}

// countEvents returns how many events satisfy keep.
func (ts *testServer) countEvents(t *testing.T, keep func(audit.Event) bool) int {
	t.Helper()
	n := 0
	for _, e := range ts.events(t) {
		if keep(e) {
			n++
		}
	}
	return n
}

// script picks the command line for this platform's test shell: cmd.exe on
// Windows, a POSIX shell elsewhere.
func script(windows, unix string) string {
	if runtime.GOOS == "windows" {
		return windows
	}
	return unix
}

type execResult struct {
	stdout, stderr string
	code           int
}

// run executes one command over an ordinary SSH session.
func run(t *testing.T, c *ssh.Client, cmd string, stdin string, env map[string]string) (execResult, error) {
	t.Helper()
	sess, err := c.NewSession()
	if err != nil {
		return execResult{}, err
	}
	defer sess.Close()
	var out, errOut bytes.Buffer
	sess.Stdout, sess.Stderr = &out, &errOut
	sess.Stdin = strings.NewReader(stdin)
	for k, v := range env {
		if err := sess.Setenv(k, v); err != nil {
			t.Fatalf("Setenv(%s): %v", k, err)
		}
	}
	err = sess.Run(cmd)
	res := execResult{stdout: out.String(), stderr: errOut.String()}
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		res.code, err = ee.ExitStatus(), nil
	}
	return res, err
}

func mustRun(t *testing.T, c *ssh.Client, cmd string, stdin string, env map[string]string) execResult {
	t.Helper()
	res, err := run(t, c, cmd, stdin, env)
	if err != nil {
		t.Fatalf("running %q: %v", cmd, err)
	}
	return res
}

// subsystemResult is what a client sees when it asks for a subsystem.
type subsystemResult struct {
	accepted       bool
	stdout, stderr string
	exit           int // -1 when no exit status arrived
}

// requestSubsystem asks for a subsystem on a raw session channel, so that
// both streams and the exit status can be observed however the server ends
// the session.
func requestSubsystem(t *testing.T, c *ssh.Client, name string) subsystemResult {
	t.Helper()
	ch, reqs, err := c.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("opening a session channel: %v", err)
	}
	defer ch.Close()
	res := subsystemResult{exit: -1}
	var out, errOut bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); io.Copy(&out, ch) }()             //nolint:errcheck
	go func() { defer wg.Done(); io.Copy(&errOut, ch.Stderr()) }() //nolint:errcheck
	res.accepted, err = ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Subsystem string }{name}))
	if err != nil {
		t.Fatalf("subsystem request: %v", err)
	}
	for req := range reqs {
		if req.Type == "exit-status" {
			var msg struct{ Status uint32 }
			if err := ssh.Unmarshal(req.Payload, &msg); err == nil {
				res.exit = int(msg.Status)
			}
		}
		if req.WantReply {
			req.Reply(true, nil) //nolint:errcheck
		}
	}
	wg.Wait()
	res.stdout, res.stderr = out.String(), errOut.String()
	return res
}

func norm(s string) string { return strings.ReplaceAll(strings.TrimSpace(s), "\r\n", "\n") }

func TestExecStreamsAndExitCode(t *testing.T) {
	ts := newTestServer(t, OriginLAN, nil)
	c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")

	res := mustRun(t, c, script(`echo out-line& echo err-line 1>&2& exit 3`, "echo out-line; echo err-line 1>&2; exit 3"), "", nil)
	if res.code != 3 {
		t.Errorf("exit code = %d, want 3", res.code)
	}
	if norm(res.stdout) != "out-line" {
		t.Errorf("stdout = %q", res.stdout)
	}
	if norm(res.stderr) != "err-line" {
		t.Errorf("stderr = %q", res.stderr)
	}

	if res := mustRun(t, c, script("echo fine", "echo fine"), "", nil); res.code != 0 || norm(res.stdout) != "fine" {
		t.Errorf("successful command = %+v", res)
	}

	// The audit trail names the client and records the command and its
	// exit status.
	if n := ts.countEvents(t, func(e audit.Event) bool {
		return e.Type == "session" && e.Client == "laptop" && e.Origin == "lan" && e.User == "alice" &&
			e.ExitCode != nil && *e.ExitCode == 3
	}); n != 1 {
		t.Errorf("audit records of the failing command = %d, want 1:\n%s", n, ts.audit)
	}
	if n := ts.countEvents(t, func(e audit.Event) bool {
		return e.Type == "session" && strings.HasPrefix(e.Detail, "exec echo out-line")
	}); n != 1 {
		t.Errorf("audit records naming the command = %d, want 1:\n%s", n, ts.audit)
	}
	if n := ts.countEvents(t, func(e audit.Event) bool { return e.Type == "auth" && e.Outcome == "ok" && e.Client == "laptop" }); n != 1 {
		t.Errorf("the successful authentication is recorded %d times, want 1", n)
	}
}

func TestExecPassesEnvAndStdin(t *testing.T) {
	ts := newTestServer(t, OriginLAN, nil)
	c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")
	res := mustRun(t, c,
		script(`echo %TAILPAW_TEST_VALUE%& findstr /n "^"`, `printf '%s\n' "$TAILPAW_TEST_VALUE"; cat`),
		"alpha\nbeta\n", map[string]string{"TAILPAW_TEST_VALUE": "from-client"})
	for _, want := range []string{"from-client", "alpha", "beta"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("stdout = %q, want it to contain %q", res.stdout, want)
		}
	}
}

func TestExecWithPowerShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("PowerShell is Windows only")
	}
	ts := newTestServer(t, OriginLAN, func(o *Options) { o.DefaultShell = shellrun.PowerShell })
	c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")
	res := mustRun(t, c, "Write-Output ('ps-' + $env:TAILPAW_TEST_VALUE); exit 4", "", map[string]string{"TAILPAW_TEST_VALUE": "ok"})
	if res.code != 4 || norm(res.stdout) != "ps-ok" {
		t.Errorf("result = %+v", res)
	}
}

func TestExecRefusals(t *testing.T) {
	ts := newTestServer(t, OriginLAN, nil)
	c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")

	// A command past the limit is refused before anything runs.
	res := mustRun(t, c, strings.Repeat("a", int(maxCommandBytes)+1), "", nil)
	if res.code != exitTooLong || !strings.Contains(res.stderr, "longer than") {
		t.Errorf("over-long command = %+v, want exit %d and an explanation", res, exitTooLong)
	}

	// A shell that cannot be started is reported as such, with the
	// conventional code.
	broken := newTestServer(t, OriginLAN, func(o *Options) { o.DefaultShell = "no-such-shell" })
	cb := broken.mustDial(t, ssh.PublicKeys(broken.enroll("laptop")), "alice")
	res = mustRun(t, cb, "echo x", "", nil)
	if res.code != exitSpawnError || !strings.Contains(res.stderr, "cannot start") {
		t.Errorf("unstartable command = %+v, want exit %d and an explanation", res, exitSpawnError)
	}

	// A shell without a command is declined with a reason, not left hanging.
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var combined bytes.Buffer
	sess.Stdout, sess.Stderr = &combined, &combined
	if err := sess.Shell(); err != nil {
		t.Fatalf("Shell: %v", err)
	}
	err = sess.Wait()
	sess.Close()
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.ExitStatus() != 1 || !strings.Contains(combined.String(), "interactive shells are not available") {
		t.Errorf("shell request: Wait = %v, output = %q; want exit 1 and an explanation", err, combined.String())
	}

	// An unknown subsystem is declined the same way rather than having
	// its request refused without a word.
	sub := requestSubsystem(t, c, "teleport")
	if !sub.accepted || sub.exit != 1 || !strings.Contains(sub.stderr, "unknown subsystem teleport") {
		t.Errorf("unknown subsystem = accepted %v, exit %d, stdout %q, stderr %q", sub.accepted, sub.exit, sub.stdout, sub.stderr)
	}

	if n := ts.countEvents(t, func(e audit.Event) bool { return e.Type == "session" && e.Outcome == "denied" }); n != 3 {
		t.Errorf("denied sessions recorded = %d, want 3 (shell, subsystem, over-long command):\n%s", n, ts.audit)
	}
}

func TestUnknownKeyIsRefusedOnceSomeoneHasPaired(t *testing.T) {
	ts := newTestServer(t, OriginLAN, nil)
	ts.enroll("laptop")
	stranger := newTestKey(t)
	if _, err := ts.dial(t, ssh.PublicKeys(stranger), "mallory"); err == nil {
		t.Fatal("an unknown key authenticated over the LAN")
	}
	if ts.store.Count() != 1 {
		t.Errorf("the unknown key was enrolled; Count = %d", ts.store.Count())
	}
	if n := ts.countEvents(t, func(e audit.Event) bool {
		return e.Type == "auth" && e.Outcome == "denied" && strings.Contains(e.Detail, "not enrolled") && e.User == "mallory"
	}); n < 1 {
		t.Errorf("no audit record of the refused key:\n%s", ts.audit)
	}
}

func TestTunnelEnrollsTheFirstKey(t *testing.T) {
	for _, origin := range []Origin{OriginTunnelWAN, OriginTunnelLAN} {
		t.Run(origin.String(), func(t *testing.T) {
			ts := newTestServer(t, origin, nil)
			key := newTestKey(t)
			c := ts.mustDial(t, ssh.PublicKeys(key), "laptop")
			res := mustRun(t, c, script("echo enrolled", "echo enrolled"), "", nil)
			if norm(res.stdout) != "enrolled" {
				t.Errorf("stdout = %q", res.stdout)
			}
			got, ok := ts.store.Lookup(key.PublicKey())
			if !ok || got.Name != "laptop" || got.Via != "tunnel" {
				t.Errorf("after the first session: %+v, %v", got, ok)
			}
			if n := ts.countEvents(t, func(e audit.Event) bool {
				return e.Type == "enroll" && e.Client == "laptop" && e.Origin == origin.String()
			}); n != 1 {
				t.Errorf("enrollment recorded %d times, want 1:\n%s", n, ts.audit)
			}
			// With someone paired, a different key is turned away, even
			// through the tunnel.
			if _, err := ts.dial(t, ssh.PublicKeys(newTestKey(t)), "mallory"); err == nil {
				t.Error("a second unknown key enrolled without a pairing window")
			}
			if ts.store.Count() != 1 {
				t.Errorf("Count = %d, want 1", ts.store.Count())
			}
		})
	}
}

func TestLANNeverEnrollsAnUnknownKey(t *testing.T) {
	ts := newTestServer(t, OriginLAN, nil)
	if _, err := ts.dial(t, ssh.PublicKeys(newTestKey(t)), "x"); err == nil {
		t.Fatal("an unknown key enrolled over the LAN")
	}
	if ts.store.Count() != 0 {
		t.Errorf("Count = %d, want 0", ts.store.Count())
	}
}

func TestPairingCodeBuysARestrictedSession(t *testing.T) {
	ts := newTestServer(t, OriginLAN, func(o *Options) {
		o.Tailpaw = func(sess gliderssh.Session) {
			io.WriteString(sess, "tailpaw-ok\n") //nolint:errcheck
			sess.Exit(0)                         //nolint:errcheck
		}
	})
	// Outside a pairing window the method gets nobody in.
	if _, err := ts.dial(t, codeAuth(t, "000000"), "x"); err == nil {
		t.Fatal("a pairing code worked with no window open")
	}
	code, _ := ts.store.OpenPairing(10*time.Minute, 5*time.Minute)
	c := ts.mustDial(t, codeAuth(t, code), "new-laptop")

	// A command is declined with the reason.
	sess, _ := c.NewSession()
	var combined bytes.Buffer
	sess.Stdout, sess.Stderr = &combined, &combined
	if err := sess.Start("echo hi"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	var ee *ssh.ExitError
	if err := sess.Wait(); !errors.As(err, &ee) || ee.ExitStatus() != 1 {
		t.Errorf("Wait = %v, want exit 1", err)
	}
	sess.Close()
	if !strings.Contains(combined.String(), "pairing code") {
		t.Errorf("output = %q, want it to explain the restriction", combined.String())
	}

	// So is SFTP.
	if sub := requestSubsystem(t, c, "sftp"); sub.exit != 1 || !strings.Contains(sub.stderr, "requires an enrolled key") {
		t.Errorf("sftp in a restricted session = exit %d, stderr %q", sub.exit, sub.stderr)
	}

	// And forwarding.
	if _, err := c.Dial("tcp", "127.0.0.1:9"); err == nil {
		t.Error("a forward was opened from a restricted session")
	}

	// The tailpaw subsystem is what the code is for.
	sub := requestSubsystem(t, c, TailpawSubsystem)
	if !sub.accepted || sub.exit != 0 || norm(sub.stdout) != "tailpaw-ok" {
		t.Errorf("tailpaw subsystem = accepted %v, exit %d, stdout %q, stderr %q", sub.accepted, sub.exit, sub.stdout, sub.stderr)
	}

	// The code works once, and a restricted session enrolled nothing.
	if _, err := ts.dial(t, codeAuth(t, code), "y"); err == nil {
		t.Error("the pairing code worked twice")
	}
	if ts.store.Count() != 0 {
		t.Errorf("Count = %d, want 0", ts.store.Count())
	}
	if n := ts.countEvents(t, func(e audit.Event) bool { return e.Type == "forward" && e.Outcome == "denied" }); n != 1 {
		t.Errorf("the refused forward is recorded %d times, want 1", n)
	}
	if n := ts.countEvents(t, func(e audit.Event) bool {
		return e.Type == "session" && e.Outcome == "denied" && e.User == "new-laptop"
	}); n != 2 {
		t.Errorf("denied sessions of the restricted connection = %d, want 2 (the command and SFTP):\n%s", n, ts.audit)
	}
}

func TestPairingCodeStopsWorkingAfterTooManyWrongGuesses(t *testing.T) {
	ts := newTestServer(t, OriginLAN, nil)
	ts.enroll("laptop")
	code, _ := ts.store.OpenPairing(time.Hour, time.Hour)
	for i := range clients.MaxPairingAttempts {
		if _, err := ts.dial(t, codeAuth(t, "wrong"), "x"); err == nil {
			t.Fatalf("a wrong code got in on guess %d", i+1)
		}
	}
	// The code is spent, and the source is throttled as well: either way
	// the right code no longer gets in.
	if _, err := ts.dial(t, codeAuth(t, code), "x"); err == nil {
		t.Error("the right code was accepted after too many wrong guesses")
	}
}

func TestSourceIsThrottledAfterFailedAuthentications(t *testing.T) {
	ts := newTestServer(t, OriginLAN, nil)
	right := ts.enroll("laptop")
	for i := range 5 {
		if _, err := ts.dial(t, ssh.PublicKeys(newTestKey(t)), "x"); err == nil {
			t.Fatalf("guess %d got in", i+1)
		}
	}
	// The block does not care which key is presented now.
	if _, err := ts.dial(t, ssh.PublicKeys(right), "laptop"); err == nil {
		t.Error("the right key got in from a throttled source")
	}
	if n := ts.countEvents(t, func(e audit.Event) bool { return e.Type == "connect" && e.Outcome == "denied" }); n != 1 {
		t.Errorf("connections dropped by the throttle = %d, want 1:\n%s", n, ts.audit)
	}
}

// TestSeveralKeysOnOneConnectionCountOnce checks that a client whose agent
// holds several keys is not mistaken for a brute-force attempt: each
// connection is charged once, and a success clears the record.
func TestSeveralKeysOnOneConnectionCountOnce(t *testing.T) {
	ts := newTestServer(t, OriginLAN, nil)
	right := ts.enroll("laptop")
	for i := range 3 { // six wrong keys in all, more than the limit of five
		c, err := ts.dial(t, ssh.PublicKeys(newTestKey(t), newTestKey(t), right), "laptop")
		if err != nil {
			t.Fatalf("connection %d: %v", i+1, err)
		}
		c.Close()
	}
}

// firstLineWriter captures the first non-empty line written to it.
type firstLineWriter struct {
	mu   sync.Mutex
	buf  strings.Builder
	got  chan string
	once sync.Once
}

func newFirstLineWriter() *firstLineWriter { return &firstLineWriter{got: make(chan string, 1)} }

func (w *firstLineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	line, _, _ := strings.Cut(w.buf.String(), "\n")
	line = strings.TrimSpace(line)
	if line != "" {
		w.once.Do(func() { w.got <- line })
	}
	return len(p), nil
}

func (w *firstLineWriter) wait(timeout time.Duration) (string, error) {
	select {
	case line := <-w.got:
		return line, nil
	case <-time.After(timeout):
		return "", errors.New("timed out waiting for the first line")
	}
}

func TestClientGoingAwayEndsTheCommandTree(t *testing.T) {
	ts := newTestServer(t, OriginLAN, func(o *Options) { o.DefaultShell = treeShell })
	c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	fw := newFirstLineWriter()
	sess.Stdout = fw
	if err := sess.Start(treeScript); err != nil {
		t.Fatalf("Start: %v", err)
	}
	line, err := fw.wait(15 * time.Second)
	if err != nil {
		t.Fatalf("the command did not report its grandchild: %v", err)
	}
	pid, err := atoiPID(line)
	if err != nil {
		t.Fatalf("the command reported %q: %v", line, err)
	}
	if !processAlive(pid) {
		t.Fatalf("grandchild %d is not running", pid)
	}

	c.Close() // the client disappears: no exit status will ever be read

	if !waitGone(pid, 15*time.Second) {
		t.Errorf("grandchild %d outlived the connection", pid)
	}
}

func TestForwardingReachesLoopbackOnly(t *testing.T) {
	ts := newTestServer(t, OriginLAN, nil)
	c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")
	echo := startEcho(t)
	_, port, _ := net.SplitHostPort(echo.Addr().String())

	roundTrip := func(target string) error {
		conn, err := c.Dial("tcp", target)
		if err != nil {
			return err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
		if _, err := io.WriteString(conn, "ping\n"); err != nil {
			return err
		}
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			return err
		}
		if line != "echo: ping\n" {
			return errors.New("unexpected reply " + line)
		}
		return nil
	}
	if err := roundTrip(net.JoinHostPort("127.0.0.1", port)); err != nil {
		t.Errorf("forward to 127.0.0.1: %v", err)
	}
	if err := roundTrip("localhost:" + port); err != nil {
		t.Errorf("forward to localhost: %v", err)
	}
	// Anywhere else is refused before a connection is attempted.
	for _, target := range []string{"192.0.2.1:80", net.JoinHostPort(ts.lanAddress(t), port), "127.0.0.1:0", "example.com:80"} {
		if err := roundTrip(target); err == nil {
			t.Errorf("forward to %s was allowed", target)
		}
	}
	if n := ts.countEvents(t, func(e audit.Event) bool { return e.Type == "forward" && e.Outcome == "ok" }); n != 2 {
		t.Errorf("allowed forwards recorded = %d, want 2", n)
	}
	if n := ts.countEvents(t, func(e audit.Event) bool { return e.Type == "forward" && e.Outcome == "denied" }); n != 4 {
		t.Errorf("refused forwards recorded = %d, want 4:\n%s", n, ts.audit)
	}
}

// lanAddress returns an address of this machine that is not loopback, to
// prove that a forward to the device's own LAN address is refused too. It
// falls back to a documentation address when the machine has none.
func (ts *testServer) lanAddress(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.IsGlobalUnicast() && !ipn.IP.IsLoopback() {
			return ipn.IP.String()
		}
	}
	return "192.0.2.9"
}

func TestSFTPServesTheFileSystem(t *testing.T) {
	ts := newTestServer(t, OriginLAN, nil)
	c := ts.mustDial(t, ssh.PublicKeys(ts.enroll("laptop")), "alice")
	sc, err := sftp.NewClient(c)
	if err != nil {
		t.Fatalf("SFTP client: %v", err)
	}
	defer sc.Close()

	dir := t.TempDir()
	first, second := remotePath(filepath.Join(dir, "first.txt")), remotePath(filepath.Join(dir, "second.txt"))
	f, err := sc.Create(first)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := f.Write([]byte("hello sftp\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if fi, err := sc.Stat(first); err != nil || fi.Size() != int64(len("hello sftp\n")) {
		t.Errorf("Stat = %+v, %v", fi, err)
	}
	entries, err := sc.ReadDir(remotePath(dir))
	if err != nil || len(entries) != 1 || entries[0].Name() != "first.txt" {
		t.Errorf("ReadDir = %v, %v", entries, err)
	}
	if err := sc.Rename(first, second); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	rf, err := sc.Open(second)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	data, err := io.ReadAll(rf)
	rf.Close()
	if err != nil || string(data) != "hello sftp\n" {
		t.Errorf("read back %q, %v", data, err)
	}
	if err := sc.Remove(second); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	// A relative path is the session user's home directory, as with OpenSSH.
	if _, err := sc.Stat("."); err != nil {
		t.Errorf("Stat(.): %v", err)
	}
	// Ending the SFTP session records it as completed.
	sc.Close()
	deadline := time.Now().Add(5 * time.Second)
	for ts.countEvents(t, func(e audit.Event) bool {
		return e.Type == "session" && e.Detail == "subsystem sftp" && e.ExitCode != nil
	}) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the SFTP session's completion is not recorded:\n%s", ts.audit)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := ts.countEvents(t, func(e audit.Event) bool {
		return e.Type == "session" && e.Detail == "subsystem sftp" && e.ExitCode != nil && *e.ExitCode == 0
	}); n != 1 {
		t.Errorf("SFTP sessions recorded as completed with exit 0 = %d, want 1:\n%s", n, ts.audit)
	}
}

// toSFTP gives path in the form SFTP expects: forward slashes.
func toSFTP(path string) string { return strings.ReplaceAll(path, `\`, "/") }

// startEcho serves a line echo on the loopback interface.
func startEcho(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				line, err := bufio.NewReader(conn).ReadString('\n')
				if err == nil {
					io.WriteString(conn, "echo: "+line) //nolint:errcheck
				}
			}(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln
}
