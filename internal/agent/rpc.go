package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sort"
	"time"
	"unicode/utf8"

	"tailpaw/internal/protocol"
	"tailpaw/internal/shellrun"
	"tailpaw/internal/tasks"
)

// Frame-size budget for one piece of output: the protocol caps a frame at
// 1 MiB and base64 makes data four thirds larger.
const maxOutputBytes = 384 << 10

// lineSlack is how near the end of a piece of output a line end has to be
// for the piece to stop after it, and how near its beginning a line start
// has to be for it to begin there. A piece cut inside a line has the next
// one begin in the middle of it, and whoever reads text by the line, to
// tell UTF-8 from GB18030, cannot read half of one.
const lineSlack = 8 << 10

var errNoTask = protocol.NewError(protocol.CodeTaskNotFound, "no task with that id")

// started is told of a program the moment it starts, or the moment it is
// known that it will not: the command, the task it became, and for one
// that did not start, why. The audit trail is written from it, so that a
// command is on record while it runs, and not only once a call which may
// wait minutes for it has returned.
type started func(command, task string, err error)

// tell reports to a hook, when there is one.
func tell(onStart started, command, task string, err error) {
	if onStart != nil {
		onStart(command, task, err)
	}
}

// taskStart starts a task and, when asked to, waits for it to finish and
// brings back its output in the same round trip.
func (a *Agent) taskStart(ctx context.Context, raw json.RawMessage) (any, error) { //nolint:dupl // the handlers share their shape on purpose
	return a.startTask(ctx, raw, nil)
}

func (a *Agent) startTask(ctx context.Context, raw json.RawMessage, onStart started) (any, error) {
	var req protocol.TaskStartRequest
	if err := protocol.DecodeParams(raw, &req); err != nil {
		tell(onStart, "", "", err)
		return nil, err
	}
	spec, err := a.spec(req)
	if err != nil {
		tell(onStart, req.Command, "", err)
		return nil, err
	}
	task, err := a.tasks.Start(spec)
	if err != nil {
		err = protocol.NewError(protocol.CodeSpawnError, "%v", err)
		tell(onStart, req.Command, "", err)
		return nil, err
	}
	tell(onStart, req.Command, string(task.Info().ID), nil)
	res := protocol.TaskStartResult{Task: taskInfo(task.Info())}
	if req.WaitS <= 0 {
		return res, nil
	}
	waitCtx, cancel := a.wait(ctx, req.WaitS)
	defer cancel()
	info, _ := task.WaitFinished(waitCtx)
	res.Task = taskInfo(info)
	if info.Status == tasks.StatusFinished {
		out := a.inline(task, spec.TTY != nil, int64(req.InlineBytes))
		res.Output = &out
	}
	return res, nil
}

// spec turns a request into what the task runner takes.
func (a *Agent) spec(req protocol.TaskStartRequest) (tasks.Spec, error) {
	spec := tasks.Spec{Command: req.Command, Dir: req.Dir, Stdin: req.Stdin}
	if req.Shell != "" {
		if !shellrun.Known(shellrun.Shell(req.Shell)) {
			return spec, protocol.NewError(protocol.CodeInvalidParams, "shell %q is not one of the device's shells", req.Shell)
		}
		spec.Shell = shellrun.Shell(req.Shell)
	}
	keys := make([]string, 0, len(req.Env))
	for k := range req.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		spec.Env = append(spec.Env, k+"="+req.Env[k])
	}
	switch req.Encoding {
	case "", protocol.EncodingSystem:
	case protocol.EncodingUTF8:
		spec.UTF8 = true
	default:
		return spec, protocol.NewError(protocol.CodeInvalidParams, "encoding %q is not one of %q and %q", req.Encoding, protocol.EncodingSystem, protocol.EncodingUTF8)
	}
	if req.TimeoutS < 0 {
		return spec, protocol.NewError(protocol.CodeInvalidParams, "timeout_s must not be negative")
	}
	spec.Timeout = time.Duration(req.TimeoutS * float64(time.Second))
	if req.WaitS < 0 || req.InlineBytes < 0 {
		return spec, protocol.NewError(protocol.CodeInvalidParams, "wait_s and inline_bytes must not be negative")
	}
	if req.TTY {
		spec.TTY = &tasks.TTYOptions{Cols: req.Cols, Rows: req.Rows}
	}
	return spec, nil
}

// wait bounds a long poll: by the request, and by the connection's life.
func (a *Agent) wait(ctx context.Context, seconds float64) (context.Context, context.CancelFunc) {
	if seconds <= 0 {
		return context.WithCancel(ctx)
	}
	// A long poll is never allowed to outlast a reasonable wait, whatever
	// the request says.
	return context.WithTimeout(ctx, time.Duration(min(seconds, 300)*float64(time.Second)))
}

func (a *Agent) taskList(context.Context, json.RawMessage) (any, error) {
	list := a.tasks.List()
	out := protocol.TaskListResult{Tasks: make([]protocol.TaskInfo, 0, len(list))}
	for _, info := range list {
		out.Tasks = append(out.Tasks, taskInfo(info))
	}
	return out, nil
}

func (a *Agent) taskGet(ctx context.Context, raw json.RawMessage) (any, error) { //nolint:dupl
	var req protocol.TaskGetRequest
	if err := protocol.DecodeParams(raw, &req); err != nil {
		return nil, err
	}
	task, ok := a.tasks.Get(tasks.ID(req.ID))
	if !ok {
		return nil, protocol.NewError(protocol.CodeTaskNotFound, "no task with id %q", req.ID)
	}
	if req.WaitS < 0 {
		return nil, protocol.NewError(protocol.CodeInvalidParams, "wait_s must not be negative")
	}
	if req.WaitS <= 0 {
		return taskInfo(task.Info()), nil // no waiting asked for: answer at once
	}
	waitCtx, cancel := a.wait(ctx, req.WaitS)
	defer cancel()
	info, _ := task.WaitFinished(waitCtx)
	return taskInfo(info), nil
}

func (a *Agent) taskOutput(ctx context.Context, raw json.RawMessage) (any, error) {
	var req protocol.TaskOutputRequest
	if err := protocol.DecodeParams(raw, &req); err != nil {
		return nil, err
	}
	if req.Offset < 0 || req.WaitS < 0 || req.MaxBytes < 0 {
		return nil, protocol.NewError(protocol.CodeInvalidParams, "offset, max_bytes and wait_s must not be negative")
	}
	task, ok := a.tasks.Get(tasks.ID(req.ID))
	if !ok {
		return nil, protocol.NewError(protocol.CodeTaskNotFound, "no task with id %q", req.ID)
	}
	st, err := stream(req.Stream, task)
	if err != nil {
		return nil, err
	}
	var c tasks.Chunk
	if req.WaitS <= 0 {
		// No waiting asked for: answer with what is there, even if that
		// is nothing. A stream that has yet to produce a byte would
		// otherwise hold the request until the task ends.
		c = task.Read(st, req.Offset, 0)
	} else {
		waitCtx, cancel := a.wait(ctx, req.WaitS)
		defer cancel()
		c, _ = task.WaitOutput(waitCtx, st, req.Offset) // a wait that ends is not an error
	}
	max := req.MaxBytes
	if max <= 0 || int64(max) > maxOutputBytes {
		max = maxOutputBytes
	}
	switch {
	case len(c.Data) > max:
		// Less came back than the stream holds from Start on, so there is
		// more after Next and the stream is not at its end yet.
		c = cutPage(c, max)
	case !c.EOF:
		// Everything there is, and more may come: the last character may
		// be still being written.
		c = holdBack(c)
	}
	return protocol.TaskOutputResult{Data: c.Data, Start: c.Start, Next: c.Next, Reset: c.Reset, EOF: c.EOF}, nil
}

// cutPage shortens a page of output to at most max bytes. It ends after a
// line where there is one that near its end, and otherwise on the edge of
// a character, so that the page reads as whole lines, or as whole
// characters of one line longer than the page. What is left out is read
// from Next on.
func cutPage(c tasks.Chunk, max int) tasks.Chunk {
	end := lineEnd(c.Data, max)
	c.Data, c.Next, c.EOF = c.Data[:end], c.Start+int64(end), false
	return c
}

// holdBack keeps in a page the beginning of a character whose rest is yet
// to come: sent as they are, those bytes would be read as text now and the
// rest of the character as text after, and neither reads right. The page
// ends just before them, and they are read from Next with what follows.
// Nothing comes back when they are all there is: there is nothing whole
// to send yet.
func holdBack(c tasks.Chunk) tasks.Chunk {
	if n := danglingUTF8(c.Data); n > 0 {
		c.Data, c.Next = c.Data[:len(c.Data)-n], c.Next-int64(n)
	}
	return c
}

// lineEnd is where a piece of output, of which data holds at least the
// first limit bytes, ends its last whole line: after the last newline
// within lineSlack of limit. Where there is none that near, it is the
// edge of the last whole character. It is never 0: a page has a first
// character to give even when that character is longer than the page, and
// so may be up to three bytes longer than asked for.
func lineEnd(data []byte, limit int) int {
	lo := max(1, limit-lineSlack)
	if i := bytes.LastIndexByte(data[lo:limit], '\n'); i >= 0 {
		return lo + i + 1
	}
	n := danglingUTF8(data[:limit])
	if n == 0 || n < limit {
		return limit - n
	}
	// All of it is the beginning of one character: the piece is that
	// character, as far as it has been written.
	return min(limit+utf8Length(data[0])-n, len(data))
}

// utf8Length is how many bytes a character beginning with c has in UTF-8;
// one for what begins none.
func utf8Length(c byte) int {
	switch {
	case c >= 0xF0 && c <= 0xF4:
		return 4
	case c >= 0xE0 && c <= 0xEF:
		return 3
	case c >= 0xC2 && c <= 0xDF:
		return 2
	}
	return 1
}

// charStart is where a piece of output that may begin inside a character
// begins one: the first byte that is not the continuation of a character
// begun before it.
func charStart(data []byte) int {
	i := 0
	for i < len(data) && !utf8.RuneStart(data[i]) {
		i++
	}
	return i
}

// danglingUTF8 is how many bytes at the end of b begin a UTF-8 character
// whose rest is not there yet: 0 when b ends on a character. It is 0 too
// when what comes before is not UTF-8: in GB18030 a byte that would begin
// a UTF-8 character is as likely the second half of one that is whole.
func danglingUTF8(b []byte) int {
	for k := 1; k <= 4 && k <= len(b); k++ {
		c := b[len(b)-k]
		if !utf8.RuneStart(c) {
			continue // the continuation of a character begun before
		}
		want := utf8Length(c)
		if k < want && utf8.Valid(b[:len(b)-k]) {
			return k
		}
		return 0
	}
	return 0
}

// stream maps a wire stream name to the task's stream. A task without a
// terminal has no "tty", and one on a terminal has no pipes; asking for
// the missing ones is an error rather than an endless empty read.
func stream(name string, task *tasks.Task) (tasks.Stream, error) {
	st := tasks.Stream(name)
	switch st {
	case tasks.Stdout, tasks.Stderr:
		if task.Info().TTY {
			return "", protocol.NewError(protocol.CodeInvalidParams, "a task on a terminal has no %s stream; read \"%s\"", name, tasks.TTY)
		}
	case tasks.TTY:
		if !task.Info().TTY {
			return "", protocol.NewError(protocol.CodeInvalidParams, "the task has no terminal, so no \"%s\" stream", tasks.TTY)
		}
	default:
		return "", protocol.NewError(protocol.CodeInvalidParams, "stream %q is not one of %q, %q and %q", name, tasks.Stdout, tasks.Stderr, tasks.TTY)
	}
	return st, nil
}

func (a *Agent) taskWrite(ctx context.Context, raw json.RawMessage) (any, error) {
	var req protocol.TaskWriteRequest
	if err := protocol.DecodeParams(raw, &req); err != nil {
		return nil, err
	}
	task, ok := a.tasks.Get(tasks.ID(req.ID))
	if !ok {
		return nil, protocol.NewError(protocol.CodeTaskNotFound, "no task with id %q", req.ID)
	}
	n, err := task.WriteInput(req.Data)
	if err != nil {
		return nil, inputError(err)
	}
	return protocol.TaskWriteResult{Written: n}, nil
}

func (a *Agent) taskResize(ctx context.Context, raw json.RawMessage) (any, error) { //nolint:dupl
	var req protocol.TaskResizeRequest
	if err := protocol.DecodeParams(raw, &req); err != nil {
		return nil, err
	}
	task, ok := a.tasks.Get(tasks.ID(req.ID))
	if !ok {
		return nil, protocol.NewError(protocol.CodeTaskNotFound, "no task with id %q", req.ID)
	}
	if err := task.Resize(req.Cols, req.Rows); err != nil {
		switch {
		case errors.Is(err, tasks.ErrNotTTY):
			return nil, protocol.NewError(protocol.CodeUnsupported, "the task has no terminal")
		case errors.Is(err, tasks.ErrClosed):
			// A terminal that is gone is not one to resize; saying the
			// platform cannot would send a reader looking in the wrong place.
			return nil, protocol.NewError(protocol.CodeInvalidParams, "the task has finished; its terminal is gone")
		}
		return nil, protocol.NewError(protocol.CodeInvalidParams, "%v", err)
	}
	return struct{}{}, nil
}

func (a *Agent) taskKill(ctx context.Context, raw json.RawMessage) (any, error) {
	var req protocol.TaskKillRequest
	if err := protocol.DecodeParams(raw, &req); err != nil {
		return nil, err
	}
	task, ok := a.tasks.Get(tasks.ID(req.ID))
	if !ok {
		return nil, protocol.NewError(protocol.CodeTaskNotFound, "no task with id %q", req.ID)
	}
	if err := task.Kill(); err != nil {
		return nil, protocol.NewError(protocol.CodeInternalError, "killing the task: %v", err)
	}
	return taskInfo(task.Info()), nil
}

func (a *Agent) taskRemove(ctx context.Context, raw json.RawMessage) (any, error) {
	var req protocol.TaskRemoveRequest
	if err := protocol.DecodeParams(raw, &req); err != nil {
		return nil, err
	}
	err := a.tasks.Remove(tasks.ID(req.ID))
	switch {
	case err == nil:
		return struct{}{}, nil
	case errors.Is(err, tasks.ErrNotFound):
		return nil, protocol.NewError(protocol.CodeTaskNotFound, "no task with id %q", req.ID)
	case errors.Is(err, tasks.ErrRunning):
		return nil, protocol.NewError(protocol.CodeInvalidParams, "the task is still running; kill it first")
	default:
		return nil, protocol.NewError(protocol.CodeInternalError, "%v", err)
	}
}

// taskCloseInput gives a task EOF on its stdin. One that has finished, or
// whose stdin is at EOF already, is left as it is and nothing is wrong: a
// task fed its last line and closed in one call often reads that line and
// ends in the moment between the two.
func (a *Agent) taskCloseInput(_ context.Context, raw json.RawMessage) (any, error) {
	var req protocol.TaskCloseInputRequest
	if err := protocol.DecodeParams(raw, &req); err != nil {
		return nil, err
	}
	task, ok := a.tasks.Get(tasks.ID(req.ID))
	if !ok {
		return nil, protocol.NewError(protocol.CodeTaskNotFound, "no task with id %q", req.ID)
	}
	if err := task.CloseInput(); err != nil {
		return nil, inputError(err)
	}
	return struct{}{}, nil
}

// The terminal methods are the task methods under other names, for a
// client that thinks in terminals. A terminal is a task on one; what
// differs is only what the parameters are called, and that a terminal has
// one stream.

// ptyOpen is task.start for a terminal: it answers at once.
func (a *Agent) ptyOpen(ctx context.Context, raw json.RawMessage) (any, error) {
	return a.openTerminal(ctx, raw, nil)
}

func (a *Agent) openTerminal(ctx context.Context, raw json.RawMessage, onStart started) (any, error) {
	var req protocol.PtyOpenRequest
	if err := protocol.DecodeParams(raw, &req); err != nil {
		tell(onStart, "", "", err)
		return nil, err
	}
	return a.startTask(ctx, mustJSON(protocol.TaskStartRequest{
		Command: req.Command, Shell: req.Shell, Dir: req.Dir, Env: req.Env, Encoding: req.Encoding,
		TTY: true, Cols: req.Cols, Rows: req.Rows, TimeoutS: req.TimeoutS,
	}), onStart)
}

// ptyRead is task.output on the terminal's stream.
func (a *Agent) ptyRead(ctx context.Context, raw json.RawMessage) (any, error) {
	var req protocol.PtyReadRequest
	if err := protocol.DecodeParams(raw, &req); err != nil {
		return nil, err
	}
	return a.taskOutput(ctx, mustJSON(protocol.TaskOutputRequest{
		ID: req.ID, Stream: protocol.StreamTTY, Offset: req.Offset, MaxBytes: req.MaxBytes, WaitS: req.WaitS,
	}))
}

// mustJSON is v as the params of a request. It cannot fail for the request
// types here, which hold strings, numbers and maps of strings.
func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// inputError names why input could not be written.
func inputError(err error) error {
	switch {
	case errors.Is(err, tasks.ErrClosed):
		return protocol.NewError(protocol.CodeInvalidParams, "the task's stdin is closed or the task has finished")
	case errors.Is(err, tasks.ErrStdinNotOpen):
		return protocol.NewError(protocol.CodeInvalidParams, "the task was not started with stdin; set stdin in task.start")
	case errors.Is(err, tasks.ErrNotStarted):
		return protocol.NewError(protocol.CodeInvalidParams, "the task is queued behind the running ones and has no stdin yet; it opens when the task starts")
	default:
		return protocol.NewError(protocol.CodeInternalError, "%v", err)
	}
}

// taskInfo is the wire form of a task's state.
func taskInfo(i tasks.Info) protocol.TaskInfo {
	return protocol.TaskInfo{
		ID: string(i.ID), Status: string(i.Status), Outcome: string(i.Outcome), ExitCode: i.ExitCode,
		Command: i.Command, Shell: i.Shell, Dir: i.Dir,
		StartedAt: i.StartedAt, FinishedAt: i.FinishedAt, TimedOut: i.TimedOut, TTY: i.TTY,
		StdoutBytes: i.StdoutBytes, StderrBytes: i.StderrBytes, Error: i.Error,
	}
}

// inline returns a finished task's output, each stream as head and tail
// when it is longer than the limit. A task on a terminal has put
// everything on one stream, which travels as Stdout.
func (a *Agent) inline(task *tasks.Task, tty bool, limit int64) protocol.InlineOutput {
	if limit <= 0 || limit > a.inlineMax {
		limit = a.inlineMax
	}
	if tty {
		return protocol.InlineOutput{Stdout: truncateStream(task, tasks.TTY, limit)}
	}
	return protocol.InlineOutput{Stdout: truncateStream(task, tasks.Stdout, limit), Stderr: truncateStream(task, tasks.Stderr, limit)}
}

func truncateStream(task *tasks.Task, st tasks.Stream, limit int64) protocol.Truncated {
	total := task.Length(st)
	if total <= limit {
		c := task.Read(st, 0, 0)
		return protocol.Truncated{Data: c.Data, Total: total}
	}
	half := limit / 2
	// The head ends after a line and the tail begins at one, wherever
	// there are any: what is left out is whole lines, and what is kept
	// reads as whole ones, each on its own. A line longer than its half is
	// cut at the edge of a character.
	head := task.Read(st, 0, int(half))
	kept := lineEnd(head.Data, len(head.Data))
	room := limit - int64(kept)
	window := task.Read(st, max(int64(kept), total-room-lineSlack), 0)
	w := window.Data
	var tail []byte
	// A line end near where the tail's room begins from the end, so that
	// the tail is no longer than that room.
	lo := max(0, len(w)-int(room)-1)
	if i := bytes.IndexByte(w[lo:min(len(w), lo+lineSlack)], '\n'); i >= 0 {
		tail = w[lo+i+1:]
	} else if len(w) > int(room) {
		// None that near: the last of the room, begun at a character.
		from := len(w) - int(room)
		tail = w[from+charStart(w[from:]):]
	} else {
		// All there is after the head, and it fits: it begins where the
		// head ended, on a line or a character.
		tail = w[charStart(w):]
	}
	data := make([]byte, 0, kept+len(tail))
	data = append(data, head.Data[:kept]...)
	data = append(data, tail...)
	return protocol.Truncated{Data: data, Truncated: true, Total: total}
}
