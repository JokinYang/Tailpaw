package protocol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"runtime/debug"
	"sync"
	"sync/atomic"
)

// Handler serves one request. Decode params with DecodeParams.
//
// Return a *Error to have that error reach the caller as it is; one
// wrapped inside another error is found and sent as it is. Any other error
// is sent as CodeInternalError with its text as the message and nothing
// more, and so is a panic. ctx is canceled once the conn ends.
type Handler func(ctx context.Context, params json.RawMessage) (result any, err error)

// Conn is one end of a subsystem channel: it answers the other end's
// requests and makes requests of its own, both at once if need be.
//
// A conn has one read loop, which the first Serve or Call starts and which
// ends only with the conn. It hands each response to the Call waiting for
// it and each request to its handler, so a client that only calls needs no
// Serve. The conn ends once, when Close is called, a write fails or the
// stream does: from then on Call returns ErrClosed, handlers are canceled
// and Serve returns.
//
// Everything is safe for concurrent use.
type Conn struct {
	rwc    io.ReadWriteCloser
	reader *frameReader
	max    int
	logf   func(format string, args ...any)

	writeMu sync.Mutex // one frame at a time, whole

	mu          sync.Mutex
	handlers    map[string]Handler
	pending     map[int64]*pendingCall
	lifeCtx     context.Context // the handlers' ctx, canceled when the conn ends
	lifeCancel  context.CancelFunc
	readStarted bool
	shut        bool  // ended by shutdown, not by the stream
	cause       error // why the conn ended, once it has
	readErr     error // the error the read loop ended with
	closed      atomic.Bool

	nextID    atomic.Int64
	done      chan struct{} // closed once the conn has ended and its read loop has exited
	closeOnce sync.Once
	closeErr  error
}

// ConnOption configures a Conn in NewConn.
type ConnOption func(*connOptions)

type connOptions struct {
	logf          func(format string, args ...any)
	maxFrameBytes int
}

// WithLogf routes the conn's diagnostics to logf: what went wrong on the
// wire and in handlers. The audit trail is not among them. Nil discards
// them, which is the default.
func WithLogf(logf func(format string, args ...any)) ConnOption {
	return func(o *connOptions) { o.logf = logf }
}

// WithMaxFrameBytes caps one incoming frame at n bytes, the newline not
// counted; the default is 1 MiB. A longer frame is answered with
// CodeParseError and skipped up to its newline.
//
// The cap applies to responses as well, and one that exceeds it can never
// be delivered: its Call waits until its ctx ends. So keep what handlers
// return below it. Values below one keep the default.
func WithMaxFrameBytes(n int) ConnOption {
	return func(o *connOptions) { o.maxFrameBytes = n }
}

// NewConn wraps rwc, one end of a subsystem channel. The conn owns rwc
// from then on: Close closes it.
func NewConn(rwc io.ReadWriteCloser, opts ...ConnOption) *Conn {
	o := connOptions{logf: func(string, ...any) {}, maxFrameBytes: defaultMaxFrameBytes}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if o.maxFrameBytes < 1 {
		o.maxFrameBytes = defaultMaxFrameBytes
	}
	if o.logf == nil {
		o.logf = func(string, ...any) {}
	}
	return &Conn{
		rwc:      rwc,
		reader:   &frameReader{r: bufio.NewReaderSize(rwc, frameBufBytes), max: o.maxFrameBytes},
		max:      o.maxFrameBytes,
		logf:     o.logf,
		handlers: map[string]Handler{},
		pending:  map[int64]*pendingCall{},
		done:     make(chan struct{}),
	}
}

// Handle routes method to h. Registering a method again replaces its
// handler; a nil handler removes it, leaving the method unanswered by
// anything but CodeMethodNotFound.
func (c *Conn) Handle(method string, h Handler) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if h == nil {
		delete(c.handlers, method)
		return
	}
	c.handlers[method] = h
}

// Serve answers the requests of the other end until the conn ends. It
// returns io.EOF for a stream that ended cleanly, the read error otherwise,
// what Close or a failed write ended the conn with (ErrClosed for Close),
// and ctx.Err() if ctx ended first. Ending ctx is the only way to
// interrupt a read, so it closes the conn. Once the conn has ended, every
// call returns at once, concurrent ones included.
//
// Each request is handled in its own goroutine, so responses come back in
// whatever order the handlers finish in, with a ctx that is canceled when
// the conn ends. A handler still running when Serve returns is canceled but
// not waited for. Notifications, requests without an id, get no answer.
func (c *Conn) Serve(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.startReader(ctx)
	select {
	case <-c.done:
		return c.endResult()
	default:
	}
	select {
	case <-c.done:
		return c.endResult()
	case <-ctx.Done():
		c.Close()
		<-c.done
		return ctx.Err()
	}
}

// Call sends a request and waits for its response. Params are omitted when
// params is nil: some servers refuse "params":null. A nil pointer counts
// as nil too.
//
// The error the other end reported comes back as *Error. Once the conn has
// ended, Call returns ErrClosed. When ctx ends, the wait stops with
// ctx.Err() and the response, should it still come, is dropped. A result
// that cannot be decoded into result is a local error, wrapping the reason.
func (c *Conn) Call(ctx context.Context, method string, params any, result any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.closed.Load() {
		return ErrClosed
	}
	var raw json.RawMessage
	if !isNil(params) {
		b, err := json.Marshal(params)
		if err != nil {
			return fmt.Errorf("protocol: encoding the params of %s: %w", method, err)
		}
		raw = b
	}
	c.startReader(context.Background())

	call := &pendingCall{done: make(chan struct{})}
	c.mu.Lock()
	if c.closed.Load() {
		c.mu.Unlock()
		return ErrClosed
	}
	id := c.nextID.Add(1)
	c.pending[id] = call
	c.mu.Unlock()

	if err := c.send(&wireOut{ID: &id, Method: method, Params: raw}); err != nil {
		c.forget(id)
		if errors.Is(err, ErrClosed) {
			return ErrClosed
		}
		return err
	}
	select {
	case <-call.done:
	case <-ctx.Done():
		// A response that still comes finds no call waiting and is
		// dropped.
		if c.forget(id) {
			return ctx.Err()
		}
		// The conn ended at the same time; its answer stands.
		<-call.done
	}
	if call.err != nil {
		return call.err
	}
	if result != nil {
		if err := json.Unmarshal(call.result, result); err != nil {
			return fmt.Errorf("protocol: decoding the result of %s: %w", method, err)
		}
	}
	return nil
}

// Close closes the stream and ends the conn: it unblocks Serve and every
// pending Call, which get ErrClosed. It is safe to call more than once.
func (c *Conn) Close() error {
	c.shutdown(ErrClosed)
	return c.closeErr
}

// DecodeParams unmarshals the params of a request into v, a pointer.
//
// Missing, empty and null params are fine: they leave v untouched, which
// is what a request type whose fields are all optional needs. Params that
// are not valid JSON for v, a wrong type included, return *Error with
// CodeInvalidParams. Fields v does not know are ignored, so a newer
// client's extra fields do not fail on an older agent.
func DecodeParams(raw json.RawMessage, v any) error {
	if rv := reflect.ValueOf(v); v == nil || rv.Kind() != reflect.Pointer || rv.IsNil() {
		return errors.New("protocol: DecodeParams needs a non-nil pointer")
	}
	if trim := bytes.TrimSpace(raw); len(trim) == 0 || bytes.Equal(trim, []byte("null")) {
		return nil
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return NewError(CodeInvalidParams, "invalid params: %v", err)
	}
	return nil
}

// pendingCall is a Call waiting for its response. It is resolved once, by
// whoever takes it out of Conn.pending.
type pendingCall struct {
	done   chan struct{}
	result json.RawMessage
	err    error
}

// resolve hands the outcome to the waiting Call.
func (p *pendingCall) resolve(result json.RawMessage, err error) {
	p.result, p.err = result, err
	close(p.done)
}

// startReader starts the read loop unless it is running or the conn has
// ended. ctx becomes the parent of the handlers' ctx.
func (c *Conn) startReader(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.readStarted || c.closed.Load() {
		return
	}
	c.readStarted = true
	c.lifeCtx, c.lifeCancel = context.WithCancel(ctx)
	go c.readLoop(c.lifeCtx)
}

// readLoop is the conn's one read loop. It exits only when the conn does.
func (c *Conn) readLoop(ctx context.Context) {
	err := c.loop(ctx)
	c.end(ErrClosed, err)
	close(c.done)
}

// loop reads frames until the stream does. Blank lines between frames are
// noise and skipped.
func (c *Conn) loop(ctx context.Context) error {
	for {
		line, err := c.reader.readLine()
		switch {
		case errors.Is(err, errOversized):
			// Too long to parse, so there is no id to answer.
			tooLong := NewError(CodeParseError, "parse error: frame is longer than the %d-byte limit", c.max)
			tooLong.Data = map[string]int{"max_frame_bytes": c.max}
			c.reply(nil, tooLong)
		case err != nil:
			return err
		default:
			c.handleFrame(ctx, line)
		}
	}
}

func (c *Conn) handleFrame(ctx context.Context, line []byte) {
	if len(bytes.TrimSpace(line)) == 0 {
		return
	}
	fr, bad := decodeFrame(line)
	if bad != nil {
		if fr.resp {
			// A malformed response cannot be answered, its sender has a
			// call waiting: fail that call instead.
			if fr.hasID {
				c.deliver(fr.id, nil, bad)
			} else {
				c.logf("protocol: dropping a malformed response: %v", bad)
			}
			return
		}
		var id *int64
		if fr.hasID {
			id = &fr.id
		}
		c.reply(id, bad)
		return
	}
	switch {
	case fr.method != "":
		if !fr.hasID {
			return // a notification: nobody waits for an answer
		}
		c.dispatch(ctx, fr.id, fr.method, fr.params)
	default:
		c.deliver(fr.id, fr.result, fr.rpcErr)
	}
}

// dispatch starts a handler for a request. One goroutine per request:
// handlers wait on tasks, and a slow one must not hold up the others.
func (c *Conn) dispatch(ctx context.Context, id int64, method string, params json.RawMessage) {
	c.mu.Lock()
	h := c.handlers[method]
	c.mu.Unlock()
	if h == nil {
		c.reply(&id, NewError(CodeMethodNotFound, "unknown method %s", truncate(method, 64)))
		return
	}
	go c.run(ctx, id, method, h, params)
}

// run calls a handler and answers its request. Whatever goes wrong on the
// way, the request gets an answer and the conn stays up: a panic, the
// handler's or one raised while encoding its result, becomes
// CodeInternalError, with its stack in the log only.
func (c *Conn) run(ctx context.Context, id int64, method string, h Handler, params json.RawMessage) {
	defer func() {
		if p := recover(); p != nil {
			c.logf("protocol: handling %s panicked: %v\n%s", method, p, debug.Stack())
			c.reply(&id, NewError(CodeInternalError, "panic handling %s: %v", method, p))
		}
	}()
	result, err := h(ctx, params)
	c.respond(id, method, result, err)
}

// respond sends the outcome of a request to its handler.
func (c *Conn) respond(id int64, method string, result any, err error) {
	out := &wireOut{ID: &id}
	var rpcErr *Error
	if errors.As(err, &rpcErr) && rpcErr == nil {
		// A nil *Error behind a non-nil error is this side's bug. Asking
		// it for its text would panic, and the other end still needs an
		// answer.
		err = errors.New("handler returned a nil *Error")
	}
	switch {
	case rpcErr != nil:
		out.Error = rpcErr
	case err != nil:
		out.Error = NewError(CodeInternalError, "%s", err.Error())
	default:
		b, merr := json.Marshal(result)
		if merr != nil {
			c.logf("protocol: the result of %s cannot be encoded: %v", method, merr)
			out.Error = NewError(CodeInternalError, "internal error: the result of %s cannot be encoded", method)
			break
		}
		out.Result = b
	}
	c.sendReported(out)
}

// reply sends an error response. A nil id sends "id":null.
func (c *Conn) reply(id *int64, e *Error) {
	c.sendReported(&wireOut{ID: id, Error: e})
}

// sendReported is send for a response, whose failure nobody can be told:
// the stream is what carried the telling.
func (c *Conn) sendReported(out *wireOut) {
	if err := c.send(out); err != nil && !errors.Is(err, ErrClosed) {
		c.logf("protocol: sending a response: %v", err)
	}
}

// send writes one frame, newline included. A write that fails ends the
// conn: a stream that cannot be written to will not carry an answer either.
func (c *Conn) send(out *wireOut) error {
	line, err := encodeFrame(out)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return ErrClosed
	}
	if _, err := c.rwc.Write(line); err != nil {
		c.logf("protocol: write failed, closing the connection: %v", err)
		c.shutdown(fmt.Errorf("%w: %v", ErrClosed, err))
		return ErrClosed
	}
	return nil
}

// deliver hands a response to the Call waiting for it. One that nobody
// waits for any more, because that Call's ctx ended or the id was never
// ours, is dropped: its sender is not waiting for an answer.
func (c *Conn) deliver(id int64, result json.RawMessage, rpcErr *Error) {
	c.mu.Lock()
	call := c.pending[id]
	delete(c.pending, id)
	c.mu.Unlock()
	if call == nil {
		c.logf("protocol: dropping the response to unknown id %d", id)
		return
	}
	if rpcErr != nil {
		call.resolve(nil, rpcErr)
		return
	}
	call.resolve(result, nil)
}

// forget takes a Call out of the pending set before its response arrives.
// It reports whether the call was still waiting.
func (c *Conn) forget(id int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, waiting := c.pending[id]
	delete(c.pending, id)
	return waiting
}

// end ends the conn: its handlers are canceled and its pending calls fail
// with ErrClosed. The first call decides what Serve reports, cause if
// shutdown ended the conn and the read error otherwise. Only shutdown
// closes rwc.
func (c *Conn) end(cause, readErr error) {
	c.mu.Lock()
	if c.closed.Load() {
		c.mu.Unlock()
		return
	}
	c.closed.Store(true)
	c.cause, c.readErr = cause, readErr
	pending := c.pending
	c.pending = nil
	cancel := c.lifeCancel
	c.lifeCancel = nil
	started := c.readStarted
	c.mu.Unlock()

	for _, call := range pending {
		call.resolve(nil, ErrClosed)
	}
	if cancel != nil {
		cancel()
	}
	if !started {
		close(c.done) // no read loop is left to
	}
}

// shutdown ends the conn with cause and closes rwc. It runs once; every
// caller gets the first close's error.
func (c *Conn) shutdown(cause error) {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.shut = true
		c.mu.Unlock()
		c.end(cause, cause)
		c.closeErr = c.rwc.Close()
	})
}

// endResult is what Serve reports once the conn has ended.
func (c *Conn) endResult() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.shut {
		return c.cause
	}
	return c.readErr
}

// isNil reports whether params is nil, a typed nil included: a nil pointer
// to a request carries no params either.
func isNil(v any) bool {
	if v == nil {
		return true
	}
	switch rv := reflect.ValueOf(v); rv.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Interface:
		return rv.IsNil()
	}
	return false
}

// truncate bounds a string that came from the other end before it is
// echoed back, such as a method name.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
