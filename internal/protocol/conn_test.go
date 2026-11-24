package protocol

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// timeout bounds every wait a test does, so that a regression hangs for
// this long instead of until go test gives up.
const timeout = 5 * time.Second

// peer is the other end of a conn's pipe, speaking raw JSON.
type peer struct {
	net.Conn
	r *bufio.Reader
}

// pipe returns a conn over one end of an in-memory pipe, and the other end.
func pipe(t *testing.T, opts ...ConnOption) (*Conn, *peer) {
	t.Helper()
	a, b := net.Pipe()
	c := NewConn(a, opts...)
	p := &peer{Conn: b, r: bufio.NewReader(b)}
	t.Cleanup(func() {
		c.Close() //nolint:errcheck
		b.Close() //nolint:errcheck
	})
	return c, p
}

// serving is pipe with Serve running on the conn; its result comes on the
// channel.
func serving(t *testing.T, opts ...ConnOption) (*Conn, *peer, <-chan error) {
	t.Helper()
	c, p := pipe(t, opts...)
	return c, p, serve(t, c)
}

func serve(t *testing.T, c *Conn) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- c.Serve(context.Background()) }()
	return done
}

// send writes frames, newline terminated.
func (p *peer) send(t *testing.T, frames ...string) {
	t.Helper()
	if err := p.SetDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	for _, f := range frames {
		if _, err := io.WriteString(p, f+"\n"); err != nil {
			t.Fatalf("sending %q: %v", f, err)
		}
	}
}

// line reads one raw frame, newline excluded.
func (p *peer) line(t *testing.T) string {
	t.Helper()
	if err := p.SetDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	line, err := p.r.ReadBytes('\n')
	if err != nil {
		t.Fatalf("reading a frame: %v", err)
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r")
}

// frame reads one frame as a JSON object.
func (p *peer) frame(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(p.line(t)), &m); err != nil {
		t.Fatalf("the frame is not a JSON object: %v", err)
	}
	return m
}

// expectError reads one frame and checks that it is an error response with
// code: for id when hasID, and with "id":null otherwise. JSON numbers come
// back as float64.
func expectError(t *testing.T, p *peer, code int, id int64, hasID bool) *Error {
	t.Helper()
	fr := p.frame(t)
	got, present := fr["id"]
	_, hasResult := fr["result"]
	switch {
	case hasResult, !present:
		t.Fatalf("frame = %v, want an error with an id", fr)
	case hasID && got != float64(id):
		t.Fatalf("frame = %v, want the error for id %d", fr, id)
	case !hasID && got != nil:
		t.Fatalf("frame = %v, want \"id\":null", fr)
	}
	var e Error
	raw, _ := json.Marshal(fr["error"])
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatalf("the error member is malformed: %v", err)
	}
	if e.Code != code {
		t.Fatalf("frame = %v, want code %d", fr, code)
	}
	return &e
}

// await reads from ch, or fails the test if nothing comes in time.
func await[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(timeout):
		t.Fatalf("nothing came within %v", timeout)
		var zero T
		return zero
	}
}

// stillOpen fails the test if the Serve result on done has arrived.
func stillOpen(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		t.Errorf("Serve already returned: %v", err)
	default:
	}
}

// logBuffer is a Logf that keeps its lines for the test to read.
type logBuffer struct {
	mu    sync.Mutex
	lines []string
}

func (l *logBuffer) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logBuffer) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// handler is a Handler that decodes params into a request type first, the
// way every handler does.
func handler[Req any](serve func(ctx context.Context, req *Req) (any, error)) Handler {
	return func(ctx context.Context, params json.RawMessage) (any, error) {
		var req Req
		if err := DecodeParams(params, &req); err != nil {
			return nil, err
		}
		return serve(ctx, &req)
	}
}

func TestCallRoundTrip(t *testing.T) {
	a, b := net.Pipe()
	server, client := NewConn(a), NewConn(b)
	t.Cleanup(func() {
		server.Close() //nolint:errcheck
		client.Close() //nolint:errcheck
	})

	started := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	exitCode := 3
	want := TaskStartRequest{
		Command: "echo hi", Dir: `C:\tmp`, Env: map[string]string{"A": "1"}, Encoding: EncodingUTF8,
		Stdin: true, Cols: 80, Rows: 24, TimeoutS: 2, WaitS: 1.5,
	}
	wantTask := TaskInfo{
		ID: "t1", Status: StatusFinished, Outcome: OutcomeError, ExitCode: &exitCode,
		Command: want.Command, Shell: "powershell", Dir: want.Dir,
		StartedAt: started, FinishedAt: started.Add(2 * time.Second),
		StdoutBytes: 5, StderrBytes: 100,
	}
	wantOutput := &InlineOutput{
		Stdout: Truncated{Data: []byte("hi\x00\xd6\xd0"), Total: 5},
		Stderr: Truncated{Data: []byte("e"), Truncated: true, Total: 100},
	}
	server.Handle(MethodTaskStart, handler(func(_ context.Context, req *TaskStartRequest) (any, error) {
		if !reflect.DeepEqual(*req, want) {
			return nil, NewError(CodeInvalidParams, "got %+v", *req)
		}
		return TaskStartResult{Task: wantTask, Output: wantOutput}, nil
	}))
	serverDone := serve(t, server)

	var res TaskStartResult
	if err := client.Call(context.Background(), MethodTaskStart, want, &res); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !reflect.DeepEqual(res.Task, wantTask) || !reflect.DeepEqual(res.Output, wantOutput) {
		t.Errorf("Call decoded %+v, want %+v", res, TaskStartResult{Task: wantTask, Output: wantOutput})
	}
	stillOpen(t, serverDone)
}

func TestCallWireFormat(t *testing.T) {
	client, p := pipe(t)

	var (
		out  TaskOutputResult
		ping PingResult
	)
	var none *TaskGetRequest // a typed nil carries no params either
	errs := make(chan error, 3)
	call := func(method string, params, result any) {
		errs <- client.Call(context.Background(), method, params, result)
	}

	go call(MethodTaskOutput, TaskOutputRequest{ID: "t1", Stream: StreamStdout, Offset: 5}, &out)
	const want = `{"jsonrpc":"2.0","id":1,"method":"task.output","params":{"id":"t1","stream":"stdout","offset":5,"max_bytes":0,"wait_s":0}}`
	if got := p.line(t); got != want {
		t.Errorf("request = %s\nwant       %s", got, want)
	}

	// ids increase, and params are left out when there are none.
	go call(MethodPing, nil, &ping)
	if got, want := p.line(t), `{"jsonrpc":"2.0","id":2,"method":"ping"}`; got != want {
		t.Errorf("request = %s, want %s", got, want)
	}
	go call(MethodPing, none, &ping)
	if got, want := p.line(t), `{"jsonrpc":"2.0","id":3,"method":"ping"}`; got != want {
		t.Errorf("request = %s, want %s", got, want)
	}

	p.send(t,
		`{"jsonrpc":"2.0","id":2,"result":{"server_time":"2026-11-24T12:00:00Z","version":"0.1.0","protocol":1}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"data":"aGk=","start":5,"next":7,"reset":false,"eof":true}}`,
		`{"jsonrpc":"2.0","id":3,"result":null}`,
	)
	for range 3 {
		if err := await(t, errs); err != nil {
			t.Errorf("Call: %v", err)
		}
	}
	if string(out.Data) != "hi" || out.Start != 5 || out.Next != 7 || out.Reset || !out.EOF {
		t.Errorf("TaskOutputResult = %+v", out)
	}
	if ping.Version != "0.1.0" || ping.Protocol != 1 || ping.ServerTime.IsZero() {
		t.Errorf("PingResult = %+v", ping)
	}
}

func TestOutOfOrderResponsesReachTheirCalls(t *testing.T) {
	client, p := pipe(t)
	const n = 8
	errs := make(chan error, n)
	got := make([]int, n)
	for i := range n {
		go func() {
			var res struct {
				N int `json:"n"`
			}
			err := client.Call(context.Background(), "echo.n", map[string]int{"n": i}, &res)
			got[i] = res.N
			errs <- err
		}()
	}
	// Every request is in before the first answer goes out.
	byID := map[int64]int{}
	for range n {
		var req struct {
			ID     int64 `json:"id"`
			Params struct {
				N int `json:"n"`
			} `json:"params"`
		}
		if err := json.Unmarshal([]byte(p.line(t)), &req); err != nil {
			t.Fatalf("the request is not JSON: %v", err)
		}
		byID[req.ID] = req.Params.N
	}
	for id := int64(n); id >= 1; id-- {
		p.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"n":%d}}`, id, byID[id]))
	}
	for range n {
		if err := await(t, errs); err != nil {
			t.Errorf("Call: %v", err)
		}
	}
	for i, g := range got {
		if g != i {
			t.Errorf("call %d got the answer to call %d", i, g)
		}
	}
}

func TestResponsesCarryTheIDOfTheirRequest(t *testing.T) {
	server, p, _ := serving(t)
	gates := []chan struct{}{make(chan struct{}), make(chan struct{}), make(chan struct{})}
	server.Handle("echo.n", handler(func(_ context.Context, req *struct {
		N int `json:"n"`
	}) (any, error) {
		<-gates[req.N] // finishes when the test lets it
		return map[string]int{"n": req.N}, nil
	}))
	p.send(t,
		`{"jsonrpc":"2.0","id":10,"method":"echo.n","params":{"n":0}}`,
		`{"jsonrpc":"2.0","id":11,"method":"echo.n","params":{"n":1}}`,
		`{"jsonrpc":"2.0","id":12,"method":"echo.n","params":{"n":2}}`,
	)
	// The handlers finish in the opposite order from their requests.
	for _, s := range []struct{ id, n float64 }{{12, 2}, {11, 1}, {10, 0}} {
		close(gates[int(s.n)])
		fr := p.frame(t)
		result, _ := fr["result"].(map[string]any)
		if fr["id"] != s.id || result["n"] != s.n {
			t.Errorf("response = %v, want the answer to id %v with n = %v", fr, s.id, s.n)
		}
	}
}

func TestHandlerErrorIsSentAsIs(t *testing.T) {
	server, p, _ := serving(t)
	detail := map[string]any{"id": "t9", "retry": false}
	refuse := func(wrapped bool) Handler {
		return func(context.Context, json.RawMessage) (any, error) {
			err := NewError(CodeTaskNotFound, "task %s not found", "t9")
			err.Data = detail
			if wrapped {
				return nil, fmt.Errorf("removing the task: %w", err)
			}
			return nil, err
		}
	}
	server.Handle("plain", refuse(false))
	server.Handle("wrapped", refuse(true))

	p.send(t, `{"jsonrpc":"2.0","id":1,"method":"plain"}`)
	if e := expectError(t, p, CodeTaskNotFound, 1, true); e.Message != "task t9 not found" || !reflect.DeepEqual(e.Data, detail) {
		t.Errorf("error = %+v, want the message and data the handler gave", e)
	}
	// The code is what the caller branches on, so it survives wrapping.
	p.send(t, `{"jsonrpc":"2.0","id":2,"method":"wrapped"}`)
	if e := expectError(t, p, CodeTaskNotFound, 2, true); e.Message != "task t9 not found" {
		t.Errorf("error = %+v, want the wrapped *Error as it is", e)
	}
}

func TestOtherHandlerFailuresBecomeInternalErrors(t *testing.T) {
	var logs logBuffer
	server, p, _ := serving(t, WithLogf(logs.logf))
	boom := errors.New("disk on fire")
	var nilErr *Error
	for method, h := range map[string]Handler{
		"error":        func(context.Context, json.RawMessage) (any, error) { return nil, boom },
		"wrapped":      func(context.Context, json.RawMessage) (any, error) { return nil, fmt.Errorf("starting: %w", boom) },
		"nilError":     func(context.Context, json.RawMessage) (any, error) { return nil, nilErr },
		"panic":        func(context.Context, json.RawMessage) (any, error) { panic("handler bug") },
		"cannotEncode": func(context.Context, json.RawMessage) (any, error) { return make(chan int), nil },
	} {
		server.Handle(method, h)
	}
	cases := []struct {
		method string
		want   string
	}{
		{"error", "disk on fire"},
		{"wrapped", "starting: disk on fire"},
		{"nilError", "handler returned a nil *Error"},
		{"panic", "panic handling panic: handler bug"},
		{"cannotEncode", "internal error: the result of cannotEncode cannot be encoded"},
	}
	for i, c := range cases {
		id := int64(i + 1)
		p.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q}`, id, c.method))
		if e := expectError(t, p, CodeInternalError, id, true); e.Message != c.want || e.Data != nil {
			t.Errorf("%s: error = %+v, want the text %q and no data", c.method, e, c.want)
		}
	}
	// The panic's stack stays on this side.
	if got := logs.all(); !strings.Contains(got, "handling panic panicked: handler bug") || !strings.Contains(got, "run(") {
		t.Errorf("the panic was not logged with its stack:\n%s", got)
	}

	// The conn is still serving.
	server.Handle(MethodPing, func(context.Context, json.RawMessage) (any, error) { return "pong", nil })
	p.send(t, `{"jsonrpc":"2.0","id":99,"method":"ping"}`)
	if fr := p.frame(t); fr["result"] != "pong" || fr["id"] != float64(99) {
		t.Errorf("frame = %v, want the answer to the ping after the failures", fr)
	}
}

func TestUnknownMethodIsRefused(t *testing.T) {
	server, p, _ := serving(t)
	server.Handle(MethodPing, func(context.Context, json.RawMessage) (any, error) { return "pong", nil })

	p.send(t, `{"jsonrpc":"2.0","id":9,"method":"no.such","params":null}`)
	if e := expectError(t, p, CodeMethodNotFound, 9, true); e.Message != "unknown method no.such" {
		t.Errorf("error = %+v", e)
	}
	// The name is the other end's, and a long one is not echoed back whole.
	p.send(t, `{"jsonrpc":"2.0","id":10,"method":"`+strings.Repeat("m", 300)+`"}`)
	if e := expectError(t, p, CodeMethodNotFound, 10, true); len(e.Message) > 100 {
		t.Errorf("error = %q, want the method name cut short", e.Message)
	}
}

func TestNotificationsGetNoAnswer(t *testing.T) {
	server, p, _ := serving(t)
	server.Handle(MethodPing, func(context.Context, json.RawMessage) (any, error) { return "pong", nil })

	// Neither a known nor an unknown notification is answered, nor is a
	// blank line: the next frame is the answer to the request after them.
	p.send(t,
		`{"jsonrpc":"2.0","method":"ping"}`,
		`{"jsonrpc":"2.0","method":"no.such"}`,
		``,
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`,
	)
	if fr := p.frame(t); fr["id"] != float64(1) || fr["result"] != "pong" {
		t.Errorf("frame = %v, want the answer to id 1 alone", fr)
	}
}

func TestInvalidFrames(t *testing.T) {
	server, p, _ := serving(t)
	server.Handle(MethodPing, func(context.Context, json.RawMessage) (any, error) { return "pong", nil })

	cases := []struct {
		name    string
		frame   string
		code    int // zero: no answer at all
		hasID   bool
		id      int64
		message string
	}{
		// An undecodable line has no id to answer.
		{"not JSON", `not json{`, CodeParseError, false, 0, "parse error"},
		{"truncated", `{"jsonrpc":"2.0","id":7,`, CodeParseError, false, 0, "parse error"},
		{"array", `[1,2]`, CodeParseError, false, 0, ""},
		{"null", `null`, CodeParseError, false, 0, ""},
		{"bare string", `"ping"`, CodeParseError, false, 0, ""},
		// A decodable but invalid request is answered with its id.
		{"other version", `{"jsonrpc":"1.0","id":1,"method":"ping"}`, CodeInvalidRequest, true, 1, `jsonrpc must be "2.0"`},
		{"no version", `{"id":1,"method":"ping"}`, CodeInvalidRequest, true, 1, ""},
		{"neither request nor response", `{"jsonrpc":"2.0","id":2}`, CodeInvalidRequest, true, 2, ""},
		{"empty method", `{"jsonrpc":"2.0","id":3,"method":""}`, CodeInvalidRequest, true, 3, ""},
		{"method not a string", `{"jsonrpc":"2.0","id":4,"method":5}`, CodeInvalidRequest, true, 4, ""},
		{"request with a result", `{"jsonrpc":"2.0","id":5,"method":"ping","result":1}`, CodeInvalidRequest, true, 5, ""},
		// An id that is not an integer cannot be answered.
		{"string id", `{"jsonrpc":"2.0","id":"a","method":"ping"}`, CodeInvalidRequest, false, 0, "id must be an integer"},
		{"fractional id", `{"jsonrpc":"2.0","id":1.5,"method":"ping"}`, CodeInvalidRequest, false, 0, ""},
		{"null id", `{"jsonrpc":"2.0","id":null,"method":"ping"}`, CodeInvalidRequest, false, 0, ""},
		// A response is never answered: whoever sent it has a call waiting,
		// not this end.
		{"response with both", `{"jsonrpc":"2.0","id":6,"result":1,"error":{"code":1,"message":"m"}}`, 0, false, 0, ""},
		{"response without id", `{"jsonrpc":"2.0","result":1}`, 0, false, 0, ""},
		{"response with a malformed error", `{"jsonrpc":"2.0","id":6,"error":{"code":"x"}}`, 0, false, 0, ""},
	}
	for _, c := range cases {
		p.send(t, c.frame)
		if c.code == 0 {
			p.send(t, `{"jsonrpc":"2.0","id":100,"method":"ping"}`)
			if fr := p.frame(t); fr["id"] != float64(100) || fr["result"] != "pong" {
				t.Errorf("%s: frame = %v, want no answer and then the answer to id 100", c.name, fr)
			}
			continue
		}
		e := expectError(t, p, c.code, c.id, c.hasID)
		if !strings.Contains(e.Message, c.message) {
			t.Errorf("%s: message = %q, want it to contain %q", c.name, e.Message, c.message)
		}
	}
}

func TestMalformedResponseFailsItsCall(t *testing.T) {
	client, p := pipe(t)
	errs := make(chan error, 3)
	for range 3 {
		go func() { errs <- client.Call(context.Background(), "m", nil, nil) }()
	}
	for range 3 {
		p.line(t)
	}
	p.send(t,
		`{"jsonrpc":"2.0","id":1,"error":{"code":"x","message":"m"}}`,
		`{"jsonrpc":"2.0","id":2,"result":{"a":1},"error":{"code":1,"message":"m"}}`,
		`{"jsonrpc":"1.0","id":3,"result":null}`,
	)
	for range 3 {
		var e *Error
		if err := await(t, errs); !errors.As(err, &e) || e.Code != CodeInvalidRequest {
			t.Errorf("Call = %v, want *Error with CodeInvalidRequest", err)
		}
	}
}

func TestOversizedFrameIsRejectedAndSkipped(t *testing.T) {
	// A frame over the limit cannot be parsed for an id, so it is answered
	// with CodeParseError and "id":null, and the rest of it is skipped: the
	// stream stays in sync and the frames after it are served.
	server, p, _ := serving(t, WithMaxFrameBytes(64))
	server.Handle("echo.s", handler(func(_ context.Context, req *struct {
		S string `json:"s"`
	}) (any, error) {
		return req.S, nil
	}))

	p.send(t, `{"jsonrpc":"2.0","id":3,"method":"echo.s","params":{"s":"`+strings.Repeat("x", 200)+`"}}`)
	e := expectError(t, p, CodeParseError, 0, false)
	if want := map[string]any{"max_frame_bytes": float64(64)}; !reflect.DeepEqual(e.Data, want) {
		t.Errorf("data = %#v, want %#v", e.Data, want)
	}

	// A frame of exactly the limit passes.
	frame := `{"jsonrpc":"2.0","id":5,"method":"echo.s","params":{"s":""}}`
	p.send(t, `{"jsonrpc":"2.0","id":5,"method":"echo.s","params":{"s":"`+strings.Repeat("y", 64-len(frame))+`"}}`)
	if fr := p.frame(t); fr["id"] != float64(5) || fr["result"] != strings.Repeat("y", 64-len(frame)) {
		t.Errorf("frame = %v, want the answer to the 64-byte request", fr)
	}
	p.send(t, frame)
	if fr := p.frame(t); fr["id"] != float64(5) || fr["result"] != "" {
		t.Errorf("frame = %v, want an empty answer", fr)
	}
}

func TestCloseUnblocksServeAndCalls(t *testing.T) {
	a, b := net.Pipe()
	server, client := NewConn(a), NewConn(b)
	t.Cleanup(func() {
		server.Close() //nolint:errcheck
		client.Close() //nolint:errcheck
	})

	started := make(chan struct{}, 2)
	canceled := make(chan struct{}, 2)
	server.Handle(MethodPing, func(ctx context.Context, _ json.RawMessage) (any, error) {
		started <- struct{}{}
		<-ctx.Done()
		canceled <- struct{}{}
		return nil, ctx.Err()
	})
	serverDone, clientDone := serve(t, server), serve(t, client)

	errs := make(chan error, 2)
	for range 2 {
		go func() { errs <- client.Call(context.Background(), MethodPing, nil, nil) }()
	}
	for range 2 {
		await(t, started)
	}
	if err := client.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	for range 2 {
		if err := await(t, errs); err != ErrClosed {
			t.Errorf("pending Call = %v, want ErrClosed", err)
		}
	}
	if err := await(t, clientDone); err != ErrClosed {
		t.Errorf("Serve on the closed conn = %v, want ErrClosed", err)
	}
	// The other end sees its stream end, which cancels its handlers.
	if err := await(t, serverDone); err != io.EOF {
		t.Errorf("Serve on the other end = %v, want io.EOF", err)
	}
	for range 2 {
		await(t, canceled)
	}
	// A closed conn refuses new calls at once, and closing again is harmless.
	if err := client.Call(context.Background(), MethodPing, nil, nil); err != ErrClosed {
		t.Errorf("Call on a closed conn = %v, want ErrClosed", err)
	}
	client.Close() //nolint:errcheck
	server.Close() //nolint:errcheck
}

func TestCallReturnsWhenItsCtxEnds(t *testing.T) {
	var logs logBuffer
	a, b := net.Pipe()
	server, client := NewConn(a), NewConn(b, WithLogf(logs.logf))
	t.Cleanup(func() {
		server.Close() //nolint:errcheck
		client.Close() //nolint:errcheck
	})

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	server.Handle("block", func(context.Context, json.RawMessage) (any, error) {
		started <- struct{}{}
		<-release
		return "too late", nil
	})
	serve(t, server)
	clientDone := serve(t, client) // the late answer still has to be read

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errs := make(chan error, 1)
	go func() { errs <- client.Call(ctx, "block", nil, nil) }()
	await(t, started)

	begin := time.Now()
	cancel()
	if err := await(t, errs); !errors.Is(err, context.Canceled) {
		t.Errorf("Call = %v, want context.Canceled", err)
	}
	if took := time.Since(begin); took > 2*time.Second {
		t.Errorf("Call took %v to give up", took)
	}

	// The answer still comes, is dropped, and the conn goes on.
	close(release)
	for begin := time.Now(); !strings.Contains(logs.all(), "unknown id 1"); time.Sleep(5 * time.Millisecond) {
		if time.Since(begin) > timeout {
			t.Fatalf("the late answer was not dropped:\n%s", logs.all())
		}
	}
	server.Handle("after", func(context.Context, json.RawMessage) (any, error) { return "pong", nil })
	var got string
	if err := client.Call(context.Background(), "after", nil, &got); err != nil || got != "pong" {
		t.Errorf("Call after the canceled one = %v, %q", err, got)
	}
	stillOpen(t, clientDone)
}

func TestStreamEndEndsTheConn(t *testing.T) {
	client, p, done := serving(t)
	errs := make(chan error, 1)
	go func() { errs <- client.Call(context.Background(), MethodPing, nil, nil) }()
	p.line(t) // the request went out

	p.Close() //nolint:errcheck
	if err := await(t, done); err != io.EOF {
		t.Errorf("Serve = %v, want io.EOF", err)
	}
	if err := await(t, errs); err != ErrClosed {
		t.Errorf("pending Call = %v, want ErrClosed", err)
	}
	if err := client.Call(context.Background(), MethodPing, nil, nil); err != ErrClosed {
		t.Errorf("Call on an ended conn = %v, want ErrClosed", err)
	}
}

func TestServeReturnsWhenItsCtxEnds(t *testing.T) {
	server, p := pipe(t)
	server.Handle(MethodPing, func(context.Context, json.RawMessage) (any, error) { return "pong", nil })
	ctx, cancel := context.WithCancel(context.Background())
	results := make(chan error, 1)
	go func() { results <- server.Serve(ctx) }()

	// The read loop is up: a request is answered.
	p.send(t, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if fr := p.frame(t); fr["result"] != "pong" {
		t.Fatalf("frame = %v, want the answer to the ping", fr)
	}

	cancel()
	if err := await(t, results); !errors.Is(err, context.Canceled) {
		t.Errorf("Serve = %v, want context.Canceled", err)
	}
	// Interrupting a read takes closing the stream.
	readErr := make(chan error, 1)
	go func() {
		_, err := p.r.ReadByte()
		readErr <- err
	}()
	if err := await(t, readErr); err != io.EOF {
		t.Errorf("reading the closed stream = %v, want io.EOF", err)
	}
	if err := server.Call(context.Background(), MethodPing, nil, nil); err != ErrClosed {
		t.Errorf("Call = %v, want ErrClosed", err)
	}
	// Serving again reports what closed the conn.
	if err := server.Serve(context.Background()); err != ErrClosed {
		t.Errorf("Serve again = %v, want ErrClosed", err)
	}
}

func TestConcurrentServesReportTheSameEnd(t *testing.T) {
	server, p, first := serving(t)
	second := serve(t, server)
	p.Close() //nolint:errcheck
	for _, done := range []<-chan error{first, second} {
		if err := await(t, done); err != io.EOF {
			t.Errorf("Serve = %v, want io.EOF", err)
		}
	}
}

func TestBothEndsCallEachOther(t *testing.T) {
	a, b := net.Pipe()
	x, y := NewConn(a), NewConn(b)
	t.Cleanup(func() {
		x.Close() //nolint:errcheck
		y.Close() //nolint:errcheck
	})
	echo := func(_ context.Context, req *struct {
		I int `json:"i"`
	}) (any, error) {
		return map[string]int{"i": req.I}, nil
	}
	x.Handle("echo", handler(echo))
	y.Handle("echo", handler(echo))
	done := make(chan error, 2)
	go func() { done <- x.Serve(context.Background()) }()
	go func() { done <- y.Serve(context.Background()) }()

	// Both ends use the same ids for their own calls.
	const n = 20
	var wg sync.WaitGroup
	for i := range n {
		for side, c := range map[string]*Conn{"x": x, "y": y} {
			wg.Add(1)
			go func(c *Conn, side string, i int) {
				defer wg.Done()
				var res struct {
					I int `json:"i"`
				}
				if err := c.Call(context.Background(), "echo", map[string]int{"i": i}, &res); err != nil || res.I != i {
					t.Errorf("call %d from %s = %v, %+v", i, side, err, res)
				}
			}(c, side, i)
		}
	}
	finished := make(chan struct{})
	go func() {
		wg.Wait()
		close(finished)
	}()
	await(t, finished)
	select {
	case err := <-done:
		t.Errorf("Serve returned while both ends were calling: %v", err)
	default:
	}
}

func TestEmptyRequestsNeedNoParams(t *testing.T) {
	server, p, _ := serving(t)
	server.Handle(MethodPing, handler(func(context.Context, *PingRequest) (any, error) { return "pong", nil }))
	server.Handle(MethodTaskList, handler(func(_ context.Context, req *TaskListRequest) (any, error) {
		return TaskListResult{Tasks: []TaskInfo{{ID: "t1", Status: StatusQueued}}}, nil
	}))
	server.Handle(MethodDeviceInfo, handler(func(_ context.Context, req *DeviceInfoRequest) (any, error) {
		return DeviceInfo{Name: "desk", LAN: LANInfo{LANMode: LANModeOff}}, nil
	}))

	// Missing, null and empty params all decode into an empty request.
	p.send(t,
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":2,"method":"device.info","params":null}`,
		`{"jsonrpc":"2.0","id":3,"method":"task.list","params":{}}`,
	)
	results := map[float64]any{}
	for range 3 {
		fr := p.frame(t)
		if _, isErr := fr["error"]; isErr {
			t.Errorf("frame = %v, want a result", fr)
		}
		results[fr["id"].(float64)] = fr["result"]
	}
	if results[1] != "pong" {
		t.Errorf("ping = %v", results[1])
	}
	if info, _ := results[2].(map[string]any); info == nil || info["name"] != "desk" {
		t.Errorf("device.info = %v", results[2])
	}
	if list, _ := results[3].(map[string]any); list == nil || list["tasks"] == nil {
		t.Errorf("task.list = %v", results[3])
	}
}

func TestHandleReplacesAndRemoves(t *testing.T) {
	server, p, _ := serving(t)
	answer := func(s string) Handler {
		return func(context.Context, json.RawMessage) (any, error) { return s, nil }
	}
	server.Handle("m", answer("one"))
	server.Handle("m", answer("two"))
	p.send(t, `{"jsonrpc":"2.0","id":1,"method":"m"}`)
	if fr := p.frame(t); fr["result"] != "two" {
		t.Errorf("frame = %v, want the replacement handler's answer", fr)
	}
	server.Handle("m", nil)
	p.send(t, `{"jsonrpc":"2.0","id":2,"method":"m"}`)
	expectError(t, p, CodeMethodNotFound, 2, true)
}

func TestConnOptions(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close() //nolint:errcheck
	defer b.Close() //nolint:errcheck

	for _, n := range []int{0, -1} {
		if c := NewConn(a, WithMaxFrameBytes(n), WithLogf(nil)); c.max != defaultMaxFrameBytes || c.reader.max != defaultMaxFrameBytes {
			t.Errorf("WithMaxFrameBytes(%d): limit = %d, want the default %d", n, c.max, defaultMaxFrameBytes)
		}
	}
	if c := NewConn(a, WithMaxFrameBytes(10)); c.max != 10 || c.reader.max != 10 {
		t.Errorf("limit = %d, want 10", c.max)
	}
}
