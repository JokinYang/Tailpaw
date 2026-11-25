package cli

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"tailpaw/internal/discover"
	"tailpaw/internal/testutil"
)

// envelope is a tool's answer, read by its contract.
type envelope struct {
	OK    bool `json:"ok"`
	Error *struct {
		Code string `json:"code"`
	} `json:"error"`
}

// toolText is what a tool answered, as the text an agent reads, with the
// contract checked on the way: isError says the opposite of ok.
func toolText(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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
	var env envelope
	if err := json.Unmarshal([]byte(text.Text), &env); err != nil {
		t.Fatalf("%s: the answer is not the JSON envelope: %v\n%s", name, err, text.Text)
	}
	if env.OK == res.IsError {
		t.Fatalf("%s: isError is %v where ok is %v:\n%s", name, res.IsError, env.OK, text.Text)
	}
	return text.Text, res.IsError
}

// TestMCPCommandInProcess is `tailpaw mcp` over pipes in place of stdio,
// spoken to with the SDK's own client: the command around the tools.
func TestMCPCommandInProcess(t *testing.T) {
	device := lanDevice(t)
	h := newHarness(t, device)
	h.pairLAN(device)

	serverIn, toServer := io.Pipe()    // what the client writes, the server reads
	fromServer, serverOut := io.Pipe() // what the server writes, the client reads
	var errOut syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	served := make(chan error, 1)
	go func() {
		served <- Execute(ctx, Options{
			Version: "0.1.0-test", Stdout: serverOut, Stderr: &errOut, Stdin: serverIn,
			AgentDir:  func() string { return h.agentDir },
			ClientDir: func() string { return h.clientDir }, DiscoverPort: h.discoverPort,
		}, []string{"mcp"})
	}()
	c := mcp.NewClient(&mcp.Implementation{Name: "tailpaw-test", Version: "0"}, nil)
	cs, err := c.Connect(ctx, &mcp.IOTransport{Reader: fromServer, Writer: toServer}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { cs.Close() }) //nolint:errcheck // done with it

	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	names := map[string]bool{}
	for _, tool := range tools.Tools {
		names[tool.Name] = true
	}
	for _, want := range []string{"list_devices", "discover_devices", "device_info", "exec", "task_start", "task_output", "task_kill", "list_dir", "read_file", "write_file", "forward", "unforward", "pty_open", "pty_read"} {
		if !names[want] {
			t.Errorf("the server does not offer %s", want)
		}
	}
	if len(names) < 23 {
		t.Errorf("the server offers %d tools", len(names))
	}
	// The answers are compact JSON, one line.
	if text, _ := toolText(t, cs, "list_devices", map[string]any{}); !strings.Contains(text, `"name":"bench-01"`) || strings.Contains(text, `_addr":"tc`) {
		t.Errorf("list_devices = %s", text)
	}
	if text, _ := toolText(t, cs, "device_info", map[string]any{"device": "bench-01"}); !strings.Contains(text, `"name":"bench-01"`) || !strings.Contains(text, `"shells"`) || strings.Contains(text, `_addr":"tc`) {
		t.Errorf("device_info = %.300s", text)
	}
	if text, _ := toolText(t, cs, "exec", map[string]any{"device": "bench-01", "command": "echo via-mcp"}); !strings.Contains(text, "via-mcp") || !strings.Contains(text, `"outcome":"success"`) {
		t.Errorf("exec = %.300s", text)
	}
	if text, failed := toolText(t, cs, "exec", map[string]any{"device": "ghost", "command": "echo hi"}); !failed || !strings.Contains(text, "device_not_found") || !strings.Contains(text, "bench-01") {
		t.Errorf("exec on an unknown device = %s", text)
	}

	// The client going away ends the server. What it said on stderr is
	// diagnostics for the client's log, where an MCP client keeps it:
	// never a protocol frame, which would be one too many on stdout's
	// behalf, and never an error.
	cs.Close() //nolint:errcheck // the client is done
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("tailpaw mcp returned %v when its client went away", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("tailpaw mcp did not return when its client went away")
	}
	if out := errOut.String(); strings.Contains(out, "jsonrpc") || strings.Contains(out, `"ok"`) {
		t.Errorf("tailpaw mcp put an answer on stderr:\n%s", out)
	}
}

// usualPortFree reports whether the usual discovery port can be bound on
// the loopback interface.
func usualPortFree() bool {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: discover.DefaultPort})
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// TestMCPCommandSubprocess is `tailpaw mcp` as a client registers it: the
// test binary started again as the program, spoken to over its real stdio
// by the SDK's command transport, with its data directory pointed at by
// TAILPAW_HOME, the one thing an MCP client's configuration can set.
func TestMCPCommandSubprocess(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip("no executable path to start again")
	}
	if !usualPortFree() {
		t.Skip("the usual discovery port is taken on this machine")
	}
	home := t.TempDir()
	// The device answers discovery on the usual port, which is the only
	// one the server, started with no options, looks at.
	device := testutil.StartDevice(t, testutil.Options{Name: "bench-01", SSH: true, Relay: true, Discovery: true, DiscoveryPort: discover.DefaultPort})

	// Pair first, with the local tool's own commands: the server reads the
	// paired devices when it starts.
	h := newHarness(t, device)
	h.clientDir = home
	h.pairLAN(device)

	cmd := exec.Command(exe, "mcp")
	cmd.Env = append(os.Environ(), homeEnv+"="+home)
	var stderr syncBuffer
	cmd.Stderr = &stderr
	c := mcp.NewClient(&mcp.Implementation{Name: "tailpaw-test", Version: "0"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cs, err := c.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("connect to `tailpaw mcp`: %v\nstderr:\n%s", err, stderr.String())
	}
	t.Cleanup(func() { cs.Close() }) //nolint:errcheck // done with it
	text, _ := toolText(t, cs, "list_devices", map[string]any{})
	if !strings.Contains(text, `"name":"bench-01"`) || strings.Contains(text, `_addr":"tc`) {
		t.Errorf("list_devices = %s", text)
	}
	text, _ = toolText(t, cs, "exec", map[string]any{"device": "bench-01", "command": "echo from-a-real-client"})
	if !strings.Contains(text, "from-a-real-client") || !strings.Contains(text, `"outcome":"success"`) {
		t.Errorf("exec through the real process = %.300s", text)
	}
	text, _ = toolText(t, cs, "discover_devices", map[string]any{})
	if !strings.Contains(text, `"name":"bench-01"`) {
		t.Errorf("discover_devices through the real process = %.300s", text)
	}
	if err := cs.Close(); err != nil {
		t.Errorf("closing the session: %v", err)
	}
	if out := stderr.String(); strings.Contains(out, "jsonrpc") || strings.Contains(out, `"ok"`) {
		t.Errorf("the server put an answer on stderr:\n%s", out)
	}
}
