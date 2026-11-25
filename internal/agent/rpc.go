package agent

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"tailpaw/internal/protocol"
	"tailpaw/internal/shellrun"
	"tailpaw/internal/tasks"
)

// Frame-size budget for one piece of output: the protocol caps a frame at
// 1 MiB and base64 makes data four thirds larger.
const maxOutputBytes = 384 << 10

var errNoTask = protocol.NewError(protocol.CodeTaskNotFound, "no task with that id")

// taskStart starts a task and, when asked to, waits for it to finish and
// brings back its output in the same round trip.
func (a *Agent) taskStart(ctx context.Context, raw json.RawMessage) (any, error) { //nolint:dupl // the handlers share their shape on purpose
	var req protocol.TaskStartRequest
	if err := protocol.DecodeParams(raw, &req); err != nil {
		return nil, err
	}
	spec, err := a.spec(req)
	if err != nil {
		return nil, err
	}
	task, err := a.tasks.Start(spec)
	if err != nil {
		return nil, protocol.NewError(protocol.CodeSpawnError, "%v", err)
	}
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
	if len(c.Data) > max {
		// Less came back than the stream holds from Start on, so there is
		// more after Next and the stream is not at its end yet.
		c.Data = c.Data[:max]
		c.Next = c.Start + int64(max)
		c.EOF = false
	}
	return protocol.TaskOutputResult{Data: c.Data, Start: c.Start, Next: c.Next, Reset: c.Reset, EOF: c.EOF}, nil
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

// taskCloseInput gives a task EOF on its stdin.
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
	var req protocol.PtyOpenRequest
	if err := protocol.DecodeParams(raw, &req); err != nil {
		return nil, err
	}
	return a.taskStart(ctx, mustJSON(protocol.TaskStartRequest{
		Command: req.Command, Shell: req.Shell, Dir: req.Dir, Env: req.Env, Encoding: req.Encoding,
		TTY: true, Cols: req.Cols, Rows: req.Rows, TimeoutS: req.TimeoutS,
	}))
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
	head := task.Read(st, 0, int(half))
	tail := task.Read(st, total-half, int(half))
	data := make([]byte, 0, len(head.Data)+len(tail.Data))
	data = append(data, head.Data...)
	data = append(data, tail.Data...)
	return protocol.Truncated{Data: data, Truncated: true, Total: total}
}
