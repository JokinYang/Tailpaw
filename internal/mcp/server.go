package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"tailpaw/internal/client"
	"tailpaw/internal/registry"
)

// server is what the tools share: the local tool's data, one connection per
// device, and what outlives a single call.
type server struct {
	client *client.Client
	pool   *client.Pool
	logf   func(format string, args ...any)

	// life ends when the server stops. A call's context is derived from it
	// as well as from the request, and a forward is registered with it: the
	// request's context dies as soon as the call returns, and a forward has
	// to outlive the call that asked for it.
	life     context.Context
	stopLife context.CancelFunc
	stopOnce sync.Once
	// closeOnce guards close, which stops the server and then releases what
	// it holds.
	closeOnce sync.Once

	mu sync.Mutex
	// forwards are listening, in the order they were asked for.
	forwards []*forward
	// terms holds the escape-sequence filter of each terminal being read.
	terms map[string]*terminal
}

// errStopping is why a call ends when the server does.
var errStopping = errors.New("the MCP server is stopping")

func newServer(c *client.Client, opts Options) *server {
	life, stop := context.WithCancel(context.Background())
	s := &server{client: c, logf: opts.Logf, life: life, stopLife: stop, terms: map[string]*terminal{}}
	if s.logf == nil {
		s.logf = func(string, ...any) {}
	}
	// A connection looks for the device on the LAN as a command line's
	// does: in the background when what the registry remembers of its
	// address is stale, and again when nothing got through and the device
	// was silent, as it is when its address changed. A device that is where
	// it was costs no call a probe.
	s.pool = c.Pool(client.ConnectOptions{Paths: opts.Connect.Paths, Offline: opts.Connect.Offline, NoDiscover: opts.Connect.NoDiscover})
	return s
}

// stop ends life, and with it every call in flight. It is safe to call more
// than once.
func (s *server) stop() {
	s.stopOnce.Do(s.stopLife)
}

// close stops the server and releases what it holds: the forwards, which
// belong to connections, and then the connections. It is safe to call more
// than once.
func (s *server) close() {
	s.closeOnce.Do(func() {
		s.stop()
		s.mu.Lock()
		forwards := s.forwards
		s.forwards, s.terms = nil, nil
		s.mu.Unlock()
		for _, f := range forwards {
			f.fw.Close() //nolint:errcheck // stopping
		}
		s.pool.Close()
	})
}

// addTools binds every tool to srv.
func (s *server) addTools(srv *mcp.Server) {
	addDeviceTools(srv, s)
	addExecTools(srv, s)
	addFileTools(srv, s)
	addForwardTools(srv, s)
	addPtyTools(srv, s)
}

// instructions is what the server says about itself when a client
// initializes. It is the one piece of prose every agent reads, so it says
// how to work with the tools rather than what each one is.
func instructions(version string) string {
	return fmt.Sprintf(`Tailpaw %s lets you work on remote devices over SSH: run commands, follow background tasks, read and write files, forward ports and drive interactive terminals.

HOW TO WORK
1. Call list_devices to see the paired devices. Every other tool acts on one of them, named by the "device" argument. Leave it out only when exactly one device is paired.
2. Call device_info before writing any command. It tells the platform, the shells and the default one, the user and the limits. Command syntax differs by shell: PowerShell or cmd on Windows, sh elsewhere.
3. Run commands with exec. It waits up to wait_s seconds (default 10). A command still running then is handed off: the result has handoff true and a task_id, the command keeps running on the device, and it is never started again. Follow it with task_output (from stdout_next and stderr_next) and end it with task_kill. task_start begins one without waiting.
4. Read every result by its shape. {"ok":true,"data":...} is a call that worked; for a command, data.outcome and data.exit_code say how the command went. {"ok":false,"error":{"code","message","detail","hint","retryable"}} is a call that did not: act on the code and the hint. unreachable or auth_failed mean the device could not be reached, or would not let this tool in. A device runs 4 tasks at a time: a fifth waits its turn (status queued) and starts when one ends, so exec hands it off like any command still running. timeout with retryable true is worth another try.

OUTPUT
Command output and file contents come back as text, with the encoding named. Output longer than a limit is cut to its head and tail, and truncated says so: read the rest with task_output. For bytes that are not text, pass raw true and get data_base64. Terminal output has its escape sequences stripped unless strip_ansi is false.

FILES AND PORTS
upload and download move files between this computer, where this server runs, and the device. forward makes a port on the device's loopback listen on this computer, and unforward closes it. Making directories, moving and deleting are commands: use exec.

LIMITS
A command is at most 8 KiB. One call writes at most 512 KiB to a task or a file; use upload for more. read_file returns 1 MiB by default, and reports truncated beyond it.`, version)
}

// contractErrors puts a failure into the envelope even when the SDK reports
// it itself. Arguments that do not match a tool's input schema are answered
// before the tool runs, as an error with bare text and nothing structured.
func contractErrors(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		res, err := next(ctx, method, req)
		r, ok := res.(*mcp.CallToolResult)
		if !ok || err != nil || !r.IsError || r.StructuredContent != nil || len(r.Content) == 0 {
			return res, err
		}
		text := ""
		if tc, ok := r.Content[0].(*mcp.TextContent); ok {
			text = strings.TrimPrefix(tc.Text, `validating "arguments": `)
		}
		e := &client.Error{Code: client.ErrInvalid, Message: text, Hint: "the arguments do not match the tool's input schema"}
		js, _ := json.Marshal(failureBody{Error: e})
		// Raw, not bytes: marshaled as bytes, the JSON would come out
		// encoded in base64.
		r.StructuredContent = json.RawMessage(js)
		r.Content = []mcp.Content{&mcp.TextContent{Text: string(js)}}
		return res, nil
	}
}

// envelope is what every tool answers with: the output contract of plan
// 4.12. Data is a pointer so that a failure has no data at all, rather than
// the zero value of one.
type envelope[Data any] struct {
	OK bool `json:"ok" jsonschema:"true when the call worked, in which case data holds its result; false when it failed, in which case error says why"`
	// Data is the tool's result.
	Data *Data `json:"data,omitempty"`
	// Error is set when OK is false.
	Error *client.Error `json:"error,omitempty"`
}

// failureBody is an envelope without its data, for a failure whose data type
// is not at hand. It encodes to the same bytes as the envelope would.
type failureBody struct {
	OK    bool          `json:"ok"`
	Error *client.Error `json:"error"`
}

// failed is a failure as MCP wants it: a tool error whose text is the
// envelope. The SDK puts the same envelope in the structured content.
func failed(e *client.Error) *mcp.CallToolResult {
	js, err := json.Marshal(failureBody{Error: e})
	if err != nil {
		// Something in Detail cannot be encoded. An agent acts on the code
		// and the message; the detail is for a person, who can do without.
		e.Detail = nil
		js, _ = json.Marshal(failureBody{Error: e})
	}
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: string(js)}}}
}

// call runs one tool. fn gets the arguments and a context that ends with the
// request or with the server, whichever comes first, and returns the tool's
// data or an error for the agent.
func call[In, Data any](s *server, ctx context.Context, in In, fn func(context.Context, *server, In) (Data, error)) (*mcp.CallToolResult, envelope[Data], error) {
	ctx, cancel := context.WithCancelCause(ctx)
	stop := context.AfterFunc(s.life, func() { cancel(errStopping) })
	defer func() { stop(); cancel(nil) }()

	data, err := fn(ctx, s, in)
	if err != nil {
		e := presentable(client.AsError(err))
		return failed(e), envelope[Data]{Error: e}, nil
	}
	return nil, envelope[Data]{OK: true, Data: &data}, nil
}

// presentable is e as a tool may return it. An unreachable device comes
// with what each route came to, and for a tunnel the address is the
// beginning of a tailcat address, cut short by the client on purpose. Even
// that beginning is left out here: an agent has no use for it, and no part
// of a credential belongs in a transcript.
func presentable(e *client.Error) *client.Error {
	attempts, ok := e.Detail.([]client.Attempt)
	if !ok {
		return e
	}
	out := make([]client.Attempt, len(attempts))
	for i, a := range attempts {
		out[i] = a
		if a.Path != string(registry.PathLANDirect) {
			out[i].Address = ""
		}
	}
	e.Detail = out
	return e
}
