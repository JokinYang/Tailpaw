package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"tailpaw/internal/client"
	"tailpaw/internal/protocol"
	"tailpaw/internal/testutil"
)

// These tests run a real agent, with its relay and its discovery responder,
// on the loopback interface; see package testutil. The server runs over
// pipes through Serve, as it runs over stdio.

func TestMain(m *testing.M) { testutil.Main(m) }

// command picks a command line in the syntax of the shell the tests use.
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

// slowCommand prints start, stays quiet for a few seconds, then prints end.
func slowCommand() string {
	return command(`echo start& ping -n 4 127.0.0.1 >nul& echo end`, "echo start; sleep 3; echo end")
}

// silentCommand writes nothing for a long while.
func silentCommand() string {
	return command(`ping -n 60 127.0.0.1 >nul`, "sleep 60")
}

// bench is a device, and a local tool paired with it, whose data the server
// is then started over.
type bench struct {
	t      *testing.T
	device *testutil.Device
	client *client.Client
	dir    string
	logs   *syncBuffer
}

// newBench starts a device that serves SSH and its relay on the loopback
// interface and answers discovery, and pairs a local tool with it. The
// pairing is what `tailpaw add --lan` does: the device approves every key
// that presents the code.
func newBench(t *testing.T, opt testutil.Options) *bench {
	t.Helper()
	if opt.Name == "" {
		opt.Name = "bench-01"
	}
	if opt.DataDir == "" {
		opt.DataDir = t.TempDir()
	}
	opt.SSH, opt.Relay, opt.Discovery = true, true, true
	b := &bench{t: t, device: testutil.StartDevice(t, opt), dir: t.TempDir(), logs: &syncBuffer{}}
	c, err := client.Open(client.Config{DataDir: b.dir, DiscoverPort: b.device.DiscoverPort()})
	if err != nil {
		t.Fatalf("client.Open: %v", err)
	}
	b.client = c
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	code, _ := b.device.OpenPairing(true)
	if _, err := c.PairLAN(ctx, testutil.Find(t, c, b.device), code, "laptop"); err != nil {
		t.Fatalf("pairing: %v", err)
	}
	return b
}

// server is the MCP server over the bench's data. Its diagnostics go to
// the bench's log, marked: the test then knows that none of it reached
// stdout.
func (b *bench) server() *mcp.Server {
	b.t.Helper()
	srv, err := start(Options{DataDir: b.dir, Version: "0.1.0-test", Logf: b.logs.printf}, func(cfg *client.Config) {
		if b.device != nil {
			cfg.DiscoverPort = b.device.DiscoverPort()
		}
	})
	if err != nil {
		b.t.Fatalf("New: %v", err)
	}
	return srv
}

// state is what the server works with, for a look from the inside.
func state(t *testing.T, srv *mcp.Server) *server {
	t.Helper()
	v, ok := servers.Load(srv)
	if !ok {
		t.Fatal("the server was not built by New")
	}
	return v.(*server)
}

// served is a server running over pipes: the client's side of them, all the
// server wrote, and a way to stop it.
type served struct {
	t          *testing.T
	ctx        context.Context
	cancel     context.CancelFunc
	exited     chan struct{} // closed once Serve returned
	err        error         // what Serve returned
	stdout     *syncBuffer   // everything the server wrote to its stdout
	toServer   *io.PipeWriter
	fromServer *io.PipeReader
}

// run serves srv the way `tailpaw mcp` does, until stop.
func run(t *testing.T, srv *mcp.Server) *served {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	serverIn, toServer := io.Pipe()    // what the client writes, the server reads
	fromServer, serverOut := io.Pipe() // what the server writes, the client reads
	s := &served{
		t: t, ctx: ctx, cancel: cancel, exited: make(chan struct{}),
		stdout: &syncBuffer{}, toServer: toServer, fromServer: fromServer,
	}
	go func() {
		// What the server writes is carried on to the client, and kept: a
		// test then checks that none of it is anything but protocol frames.
		s.err = Serve(ctx, srv, serverIn, tee{record: s.stdout, forward: serverOut, toClient: serverOut})
		close(s.exited)
	}()
	t.Cleanup(func() {
		cancel()
		s.await()
		toServer.Close()  //nolint:errcheck // the end of the server's input
		serverOut.Close() //nolint:errcheck // and of its output, should the server have left it open
	})
	return s
}

// stop ends the server and returns what Serve did.
func (s *served) stop() error {
	s.t.Helper()
	s.cancel()
	s.await()
	return s.err
}

// await waits for Serve to return once its context ended.
func (s *served) await() {
	s.t.Helper()
	select {
	case <-s.exited:
	case <-time.After(30 * time.Second):
		s.t.Error("Serve did not return after its context ended")
	}
}

// connect is a client session with the server, speaking version: the latest
// one when empty.
func (s *served) connect(version string) *mcp.ClientSession {
	s.t.Helper()
	c := mcp.NewClient(&mcp.Implementation{Name: "tailpaw-test", Version: "0"}, nil)
	cs, err := c.Connect(s.ctx, &mcp.IOTransport{Reader: s.fromServer, Writer: s.toServer},
		&mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		s.t.Fatalf("connect: %v", err)
	}
	s.t.Cleanup(func() { cs.Close() }) //nolint:errcheck // done with it
	return cs
}

// reply is a tool's answer, read by its contract.
type reply struct {
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data"`
	Error *client.Error   `json:"error"`
}

// ask calls a tool and checks that its answer keeps the contract: isError
// says the opposite of ok, and the text an agent reads is the same JSON as
// the structured content.
func ask(t *testing.T, cs *mcp.ClientSession, name string, args any) reply {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if len(res.Content) != 1 {
		t.Fatalf("%s: %d content blocks, want the one that carries the JSON", name, len(res.Content))
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("%s: content is a %T, want text", name, res.Content[0])
	}
	structured, err := json.Marshal(res.StructuredContent)
	if err != nil || res.StructuredContent == nil {
		t.Fatalf("%s: no structured content; the text is %q", name, text.Text)
	}
	sameJSON(t, name, text.Text, structured)
	var r reply
	if err := json.Unmarshal(structured, &r); err != nil {
		t.Fatalf("%s: the answer is not the envelope: %v\n%s", name, err, structured)
	}
	if res.IsError == r.OK {
		t.Fatalf("%s: isError is %v and ok is %v, which disagree\n%s", name, res.IsError, r.OK, structured)
	}
	return r
}

// into fails unless the call worked, and decodes its data into v, which is
// emptied first: what a call leaves out must not read as what an earlier
// call left behind.
func (r reply) into(t *testing.T, v any) {
	t.Helper()
	if !r.OK {
		t.Fatalf("the call failed: %+v", r.Error)
	}
	elem := reflect.ValueOf(v).Elem()
	elem.Set(reflect.Zero(elem.Type()))
	if err := json.Unmarshal(r.Data, v); err != nil {
		t.Fatalf("decoding the data: %v\n%s", err, r.Data)
	}
}

// failure fails unless the call failed with code, and returns the error.
func (r reply) failure(t *testing.T, code string) *client.Error {
	t.Helper()
	if r.OK {
		t.Fatalf("the call worked, want %s:\n%s", code, r.Data)
	}
	if r.Error.Code != code {
		t.Fatalf("the call failed with %s, want %s: %+v", r.Error.Code, code, r.Error)
	}
	return r.Error
}

// sameJSON fails when two texts do not hold the same JSON value.
func sameJSON(t *testing.T, what, a string, b []byte) {
	t.Helper()
	var x, y any
	if err := json.Unmarshal([]byte(a), &x); err != nil {
		t.Fatalf("%s: the text content is not JSON: %v\n%q", what, err, a)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatalf("%s: the structured content is not JSON: %v", what, err)
	}
	if !reflect.DeepEqual(x, y) {
		t.Fatalf("%s: the text content and the structured content differ:\n%s\n%s", what, a, b)
	}
}

// syncBuffer is a buffer that several goroutines may write to.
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

// tee writes to two writers, in turn, and ends the one it forwards to when
// it is ended, as the server ends its output when it is done.
type tee struct {
	record, forward io.Writer
	toClient        *io.PipeWriter
}

func (t tee) Write(p []byte) (int, error) {
	if _, err := t.record.Write(p); err != nil {
		return 0, err
	}
	return t.forward.Write(p)
}

func (t tee) Close() error { return t.toClient.Close() }

// printf is a Logf that marks what it writes, so that a test can tell its
// lines from everything else.
func (b *syncBuffer) printf(format string, args ...any) {
	fmt.Fprintf(b, "LOGF-MARKER "+format+"\n", args...)
}

// TestSmoke is the flow of plan section 8, under the protocol version the
// SDK speaks newest and under the one most clients speak today.
func TestSmoke(t *testing.T) {
	for _, version := range []string{"", "2025-06-18"} {
		name := "protocol " + version
		if version == "" {
			name = "protocol latest"
		}
		t.Run(name, func(t *testing.T) {
			b := newBench(t, testutil.Options{})
			s := run(t, b.server())
			cs := s.connect(version)

			// Every tool is there.
			// Every tool is there: 3 for devices, 7 for commands, 6 for
			// files, 2 for forwards and 5 for terminals.
			if tools := listTools(t, cs); len(tools) != 23 {
				t.Fatalf("%d tools, want 23: %v", len(tools), sortedKeys(tools))
			}

			// What kind of machine it is, before any command is written.
			var info protocol.DeviceInfo
			ask(t, cs, "device_info", nil).into(t, &info)
			if info.Name != "bench-01" || info.OS != runtime.GOOS || info.Shells.Default == "" || info.User == "" ||
				info.Limits.MaxRunning == 0 || info.LAN.LANMode == "" || info.PairedAs != "laptop" {
				t.Errorf("device_info = %+v", info)
			}

			// A command that finishes comes back whole.
			var ran execData
			ask(t, cs, "exec", map[string]any{"command": "echo tailpaw-smoke", "shell": shell()}).into(t, &ran)
			if ran.Outcome != protocol.OutcomeSuccess || ran.ExitCode == nil || *ran.ExitCode != 0 || ran.Handoff ||
				!strings.Contains(ran.Stdout.Text, "tailpaw-smoke") || ran.Next != "" {
				t.Fatalf("exec = %+v", ran)
			}

			// One that does not finish is handed off at once: it runs on as
			// a task, and nothing started it a second time.
			slow := slowCommand()
			began := time.Now()
			var off execData
			ask(t, cs, "exec", map[string]any{"command": slow, "shell": shell(), "wait_s": 0}).into(t, &off)
			if took := time.Since(began); took > 8*time.Second {
				t.Fatalf("exec with wait_s 0 took %v: it waited instead of handing the command off", took)
			}
			if !off.Handoff || off.Outcome != client.OutcomeHandoff || off.TaskID == "" || off.ExitCode != nil ||
				off.Task.Status != protocol.StatusRunning || !strings.Contains(off.Next, off.TaskID) {
				t.Fatalf("a handed-off command = %+v", off)
			}
			withCommand := func() (ids []string) {
				var tasks []protocol.TaskInfo
				ask(t, cs, "task_list", nil).into(t, &tasks)
				for _, task := range tasks {
					if task.Command == slow {
						ids = append(ids, task.ID)
					}
				}
				return ids
			}
			if ids := withCommand(); len(ids) != 1 || ids[0] != off.TaskID {
				t.Fatalf("the handed-off command is %v in the task list, want it once as %s", ids, off.TaskID)
			}

			// It is followed from where its output ended, a read at a time,
			// until the device says the stream is over.
			var got strings.Builder
			for offset, reads := off.StdoutNext, 0; ; reads++ {
				var out outputData
				ask(t, cs, "task_output", map[string]any{"task_id": off.TaskID, "offset": offset, "wait_s": 20}).into(t, &out)
				if out.TaskID != off.TaskID || out.Stream != protocol.StreamStdout || out.Reset {
					t.Fatalf("the output after the handoff = %+v", out)
				}
				got.WriteString(out.Data)
				offset = out.Next
				if out.EOF {
					break
				}
				if reads > 20 {
					t.Fatalf("the output never ends; so far %q", got.String())
				}
			}
			if !strings.Contains(got.String(), "end") {
				t.Fatalf("the output after the handoff is %q, want it to end with end", got.String())
			}

			// And ended, which for a finished command only reports it.
			var final protocol.TaskInfo
			ask(t, cs, "task_kill", map[string]any{"task_id": off.TaskID}).into(t, &final)
			if final.Status != protocol.StatusFinished || final.Outcome != protocol.OutcomeSuccess || final.ExitCode == nil || *final.ExitCode != 0 {
				t.Fatalf("the killed task = %+v", final)
			}
			if ids := withCommand(); len(ids) != 1 {
				t.Fatalf("after the handoff the command is in the task list %d times, want once", len(ids))
			}

			// The devices, both as paired and as heard.
			var devices []deviceView
			ask(t, cs, "list_devices", nil).into(t, &devices)
			if len(devices) != 1 || devices[0].Name != "bench-01" || !devices[0].HasLANRelay || devices[0].SSHPort == 0 {
				t.Fatalf("list_devices = %+v", devices)
			}
			var found []discoveredView
			ask(t, cs, "discover_devices", nil).into(t, &found)
			if len(found) == 0 || found[0].Name != "bench-01" || !found[0].Enrolled || len(found[0].Addresses) == 0 || found[0].Addresses[0].Source == "" {
				t.Fatalf("discover_devices = %+v", found)
			}

			// Only protocol frames reached stdout: every line is one JSON-RPC
			// message, and none of the diagnostics is among them.
			assertOnlyFrames(t, s.stdout.String())
			if !strings.Contains(b.logs.String(), "LOGF-MARKER") {
				t.Fatal("nothing was logged, so stdout was not put to the test")
			}
		})
	}
}

// assertOnlyFrames fails when any line of out is not a JSON-RPC message.
func assertOnlyFrames(t *testing.T, out string) {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(out))
	for n := 1; ; n++ {
		var msg struct {
			JSONRPC string `json:"jsonrpc"`
		}
		if err := dec.Decode(&msg); errors.Is(err, io.EOF) {
			return
		} else if err != nil {
			t.Fatalf("stdout line %d is not JSON: %v\n%s", n, err, out)
		}
		if msg.JSONRPC != "2.0" {
			t.Fatalf("stdout line %d is not a JSON-RPC message: %q", n, out)
		}
	}
}

// listTools is every tool the server offers, by name.
func listTools(t *testing.T, cs *mcp.ClientSession) map[string]*mcp.Tool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	tools := make(map[string]*mcp.Tool, len(res.Tools))
	for _, tool := range res.Tools {
		tools[tool.Name] = tool
	}
	return tools
}

// TestTools is what the server tells a client about its tools: all of them,
// with their annotations, and with the one rule every tool that acts on a
// device states.
func TestTools(t *testing.T) {
	b := newBench(t, testutil.Options{})
	s := run(t, b.server())
	tools := listTools(t, s.connect(""))

	// name → read-only, destructive, idempotent. The last only says
	// something for a tool that is not read-only.
	want := map[string][3]bool{
		"list_devices":     {true, false, false},
		"discover_devices": {true, false, false},
		"device_info":      {true, false, false},
		"task_status":      {true, false, false},
		"task_output":      {true, false, false},
		"task_list":        {true, false, false},
		"list_dir":         {true, false, false},
		"read_file":        {true, false, false},
		"stat":             {true, false, false},
		"pty_read":         {true, false, false},

		"task_kill":  {false, true, true},
		"task_write": {false, true, false},
		"write_file": {false, true, true},
		"upload":     {false, true, false},
		"download":   {false, true, true},
		"pty_write":  {false, true, false},
		"pty_close":  {false, true, true},
		"unforward":  {false, true, false},

		"exec":       {false, true, false},
		"task_start": {false, true, false},
		"pty_open":   {false, true, false},
		"pty_resize": {false, false, true},
		"forward":    {false, false, false},
	}
	for name, w := range want {
		tool, ok := tools[name]
		if !ok {
			t.Errorf("no tool %q", name)
			continue
		}
		a := tool.Annotations
		if a == nil || a.ReadOnlyHint != w[0] || a.DestructiveHint == nil || *a.DestructiveHint != w[1] ||
			a.IdempotentHint != w[2] || a.OpenWorldHint == nil || !*a.OpenWorldHint {
			t.Errorf("%s: annotations = %+v, want read-only %v, destructive %v, idempotent %v, and all four set",
				name, a, w[0], w[1], w[2])
		}
		if tool.OutputSchema == nil {
			t.Errorf("%s: no output schema", name)
		}
		if tool.Description == "" {
			t.Errorf("%s: no description", name)
		}
		if name != "list_devices" && name != "discover_devices" && !strings.Contains(tool.Description, deviceRule) {
			t.Errorf("%s: the description does not say how the device is given", name)
		}
	}
	if len(tools) != len(want) {
		t.Errorf("%d tools, want %d: %v", len(tools), len(want), sortedKeys(tools))
	}
}

func sortedKeys[M ~map[string]V, V any](m M) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
