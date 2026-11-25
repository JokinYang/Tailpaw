package mcp

import (
	"context"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"tailpaw/internal/client"
	"tailpaw/internal/protocol"
)

// Limits on what one call asks for. The first three are the plan's; the
// others keep a result inside the frame the device's protocol allows, or
// match what the device allows anyway.
const (
	// maxCommand is the length of a command line.
	maxCommand = 8 << 10
	// defaultWait is how long exec waits for a command when not told.
	defaultWait = 10 * time.Second
	// maxWait matches the device, which never lets a wait outlast this.
	maxWait = 300 * time.Second
	// defaultInline and maxInline are how much of each stream an exec
	// returns. The most the device sends is 384 KiB a stream, and two full
	// ones in base64 would overflow the 1 MiB frame they travel in.
	defaultInline = 64 << 10
	maxInline     = 256 << 10
	// defaultRead and maxRead are how much one task_output or pty_read
	// returns, which are the device's own.
	defaultRead = 64 << 10
	maxRead     = 384 << 10
)

// commandArgs are what a command takes beyond its text.
type commandArgs struct {
	Shell    string            `json:"shell,omitempty" jsonschema:"one of the shells device_info lists for the device (pwsh, cmd or sh); empty means its default"`
	Dir      string            `json:"dir,omitempty" jsonschema:"the working directory on the device; empty means the agent's own"`
	Env      map[string]string `json:"env,omitempty" jsonschema:"environment variables for the command, on top of the agent's"`
	Encoding string            `json:"encoding,omitempty" jsonschema:"\"system\", the device's own encoding (the default), or \"utf8\", which on Windows makes native tools speak English rather than the user's language"`
	TimeoutS *float64          `json:"timeout_s,omitempty" jsonschema:"end the command once it has run this many seconds; empty means the device's default, which device_info tells along with the most it allows"`
}

// options validates the arguments and turns them into what the client takes.
func (a commandArgs) options() (client.ExecOptions, error) {
	switch a.Encoding {
	case "", protocol.EncodingSystem, protocol.EncodingUTF8:
	default:
		return client.ExecOptions{}, refused("encoding is \"system\" or \"utf8\"", "encoding %q is not one of %q and %q",
			a.Encoding, protocol.EncodingSystem, protocol.EncodingUTF8)
	}
	if err := nonNegative("timeout_s", a.TimeoutS); err != nil {
		return client.ExecOptions{}, err
	}
	return client.ExecOptions{Shell: a.Shell, Dir: a.Dir, Env: a.Env, Encoding: a.Encoding, Timeout: seconds(a.TimeoutS, 0)}, nil
}

// runArgs are a command to start: its text, and what else it takes.
type runArgs struct {
	Command string `json:"command" jsonschema:"the command line, in the syntax of the device's shell; at most 8 KiB"`
	commandArgs
}

// checked is runArgs once validated, as the request the device takes.
func (r runArgs) checked() (protocol.TaskStartRequest, error) {
	switch {
	case r.Command == "":
		return protocol.TaskStartRequest{}, invalid("the command is empty")
	case len(r.Command) > maxCommand:
		return protocol.TaskStartRequest{}, refused("put a longer script in a file: write_file or upload it, then run that",
			"the command is %d bytes; the most is %d", len(r.Command), maxCommand)
	}
	opts, err := r.commandArgs.options()
	if err != nil {
		return protocol.TaskStartRequest{}, err
	}
	return protocol.TaskStartRequest{
		Command: r.Command, Shell: opts.Shell, Dir: opts.Dir, Env: opts.Env, Encoding: opts.Encoding,
		TimeoutS: opts.Timeout.Seconds(),
	}, nil
}

// taskIn names a task on a device.
type taskIn struct {
	deviceArg
	TaskID string `json:"task_id" jsonschema:"the task, as exec, task_start or pty_open returned it in task_id"`
}

// sized is n as a size an agent asked for: def when it asked for none, and
// never more than max. The device would bound it the same way, but what a
// tool's description promises should not rest on the device's configuration.
func sized(n, def, max int) int {
	if n <= 0 {
		return def
	}
	return min(n, max)
}

// execIn is what exec takes.
type execIn struct {
	deviceArg
	runArgs
	WaitS *float64 `json:"wait_s,omitempty" jsonschema:"how long to wait for the command to finish, in seconds: the default is 10 and the most is 300. 0 answers at once, so the command comes back handed off"`
	// InlineBytes is how much of each output stream to return, from its head
	// and its tail.
	InlineBytes int `json:"inline_bytes,omitempty" jsonschema:"how much of each output stream to bring back, head and tail (the default is 64 KiB and the most is 256 KiB)"`
}

// execData is what exec returns: the command's result as package client
// shapes it, and once it is handed off, what to do about that.
type execData struct {
	client.ExecResult
	// Next is set when the command was handed off.
	Next string `json:"next,omitempty" jsonschema:"set when the command was handed off: it runs on as task_id, and this says how to follow it and end it"`
}

// outputData is what reading a stream returns: one piece of it, and where
// the next one goes on.
type outputData struct {
	TaskID string `json:"task_id"`
	Stream string `json:"stream,omitempty" jsonschema:"the stream that was read"`
	Start  int64  `json:"start" jsonschema:"the offset data begins at"`
	Next   int64  `json:"next" jsonschema:"the offset after data, where the next read goes on"`
	Reset  bool   `json:"reset" jsonschema:"the output at the offset asked for is no longer held by the device: data begins at start, the oldest byte it still has, and what came before is lost"`
	EOF    bool   `json:"eof" jsonschema:"nothing comes after next: the task has finished"`
	// Encoding says how data was decoded; data_base64 stands in for data,
	// with raw.
	Encoding   string `json:"encoding,omitempty" jsonschema:"how data was decoded: utf-8 or gb18030"`
	Data       string `json:"data,omitempty" jsonschema:"the output as text"`
	DataBase64 string `json:"data_base64,omitempty" jsonschema:"the output as it came, in base64; given instead of data when raw was asked for"`
}

// writtenData is what writing to a task returns.
type writtenData struct {
	Written int  `json:"written" jsonschema:"how many bytes the task took"`
	Closed  bool `json:"closed,omitempty" jsonschema:"the task's stdin is closed: it has the end of its input"`
}

func addExecTools(srv *mcp.Server, s *server) {
	add(srv, s, tool{
		name: "exec",
		description: "Run a command on a device and wait for it. Call device_info first: the command is a line for the device's shell, and the syntax differs (PowerShell or cmd on Windows, sh elsewhere).\n" +
			"It waits up to wait_s seconds (default 10). A command still running then is handed off: data.handoff is true and data.task_id names a task that keeps running on the device, unattended. It is not killed, and it is never started again: follow it with task_output from data.stdout_next and data.stderr_next, and end it with task_kill. data.next spells this out.\n" +
			"For a command that finished, data.outcome (success, error, timeout or killed) and data.exit_code say how it went: ok is about the call, not about the command. Output longer than inline_bytes comes back as its head and tail, with data.truncated set; read the rest with task_output.",
		destructive: true,
	}, func(ctx context.Context, s *server, in execIn) (execData, error) {
		req, err := in.runArgs.checked()
		if err != nil {
			return execData{}, err
		}
		if err := nonNegative("wait_s", in.WaitS); err != nil {
			return execData{}, err
		}
		wait := min(seconds(in.WaitS, defaultWait), maxWait)
		req.InlineBytes = sized(in.InlineBytes, defaultInline, maxInline)
		var data execData
		err = s.onDevice(ctx, in.Device, func(sess *client.Session) (err error) {
			if wait == 0 {
				data.ExecResult, err = startOnly(ctx, sess, req)
			} else {
				data.ExecResult, err = sess.Exec(ctx, req.Command, client.ExecOptions{
					Shell: req.Shell, Dir: req.Dir, Env: req.Env, Encoding: req.Encoding,
					Timeout: seconds(in.TimeoutS, 0), Wait: wait, InlineBytes: req.InlineBytes,
				})
			}
			return err
		})
		if err != nil {
			return execData{}, err
		}
		if data.Handoff {
			id := data.TaskID
			data.Next = fmt.Sprintf("The command is still running on the device as task %s, and was not started again. "+
				"Read what it writes with task_output (task_id %s; stream \"stdout\" from offset %d, and stream \"stderr\" from offset %d) "+
				"until eof is true, then end it with task_kill.", id, id, data.StdoutNext, data.StderrNext)
		}
		return data, nil
	})

	add(srv, s, tool{
		name: "task_start",
		description: "Start a command on a device and return at once with its task id, without waiting for output. Read the output with task_output and end the task with task_kill. For a command that should finish, exec does all of that in one call.\n" +
			"With stdin true, task_write can feed the command: that drives most interactive programs, which read a pipe as readily as a terminal. With tty true the command runs on a pseudo-terminal, which pty_open is the fuller form of.\n" +
			"One thing to know on a Windows device: a command with stdin true that is too long for one command line (some 2,600 characters) reaches the shell by another way, and the shell then reads the input to its end before it exits, whatever the command did. A command like that which is meant to end on its own needs task_write with close after it, or task_kill.",
		destructive: true,
	}, func(ctx context.Context, s *server, in taskStartIn) (protocol.TaskStartResult, error) {
		req, err := in.runArgs.checked()
		if err != nil {
			return protocol.TaskStartResult{}, err
		}
		if in.Cols < 0 || in.Rows < 0 {
			return protocol.TaskStartResult{}, invalid("cols and rows must not be negative")
		}
		req.Stdin, req.TTY, req.Cols, req.Rows = in.Stdin, in.TTY, in.Cols, in.Rows
		var res protocol.TaskStartResult
		err = s.onDevice(ctx, in.Device, func(sess *client.Session) (err error) {
			res, err = sess.TaskStart(ctx, req)
			return err
		})
		return res, err
	})

	add(srv, s, tool{
		name:        "task_status",
		description: "Get a task's state: whether it is running or finished, and once it is, its outcome and exit code. With wait_s it waits for the task to finish first.",
		readOnly:    true,
	}, func(ctx context.Context, s *server, in taskStatusIn) (protocol.TaskInfo, error) {
		if err := nonNegative("wait_s", in.WaitS); err != nil {
			return protocol.TaskInfo{}, err
		}
		var info protocol.TaskInfo
		err := s.onDevice(ctx, in.Device, func(sess *client.Session) (err error) {
			info, err = sess.TaskGet(ctx, in.TaskID, min(seconds(in.WaitS, 0), maxWait))
			return err
		})
		return info, err
	})

	add(srv, s, tool{
		name:        "task_output",
		description: "Read one output stream of a task, from an offset: stdout, stderr, or tty for a task on a terminal. data is text, decoded, with the encoding named; raw gives the exact bytes as data_base64 instead. Read on from data.next until data.eof is true. With wait_s the call waits for output when there is none at the offset, which is how a running task is followed.",
		readOnly:    true,
	}, func(ctx context.Context, s *server, in taskOutputIn) (outputData, error) {
		if err := nonNegative("wait_s", in.WaitS); err != nil {
			return outputData{}, err
		}
		if in.Offset < 0 {
			return outputData{}, invalid("offset must not be negative")
		}
		var out outputData
		err := s.onDevice(ctx, in.Device, func(sess *client.Session) (err error) {
			var res protocol.TaskOutputResult
			res, err = sess.TaskOutput(ctx, in.TaskID, in.Stream, in.Offset, sized(in.MaxBytes, defaultRead, maxRead), min(seconds(in.WaitS, 0), maxWait))
			out = piece(in.TaskID, in.Stream, res, in.Raw)
			return err
		})
		return out, err
	})

	add(srv, s, tool{
		name: "task_write",
		description: "Write to a task's stdin, as text or as base64, and close the stdin when asked. The task must have been started with stdin true (task_start). A line ends with a newline. " +
			"close gives the task the end of its input, which is what releases a program that reads its input to the last, such as sort or wc: without it such a task waits for good.",
		destructive: true,
	}, func(ctx context.Context, s *server, in taskWriteIn) (writtenData, error) {
		data, err := content(in.Data, in.DataBase64)
		if err != nil {
			return writtenData{}, err
		}
		var out writtenData
		err = s.onDevice(ctx, in.Device, func(sess *client.Session) (err error) {
			// With nothing to close, a write is still made, empty or not:
			// the device says whether the task takes input at all.
			if len(data) > 0 || !in.Close {
				if out.Written, err = sess.TaskWrite(ctx, in.TaskID, data); err != nil {
					return err
				}
			}
			if in.Close {
				if err = sess.TaskCloseInput(ctx, in.TaskID); err != nil {
					return err
				}
				out.Closed = true
			}
			return nil
		})
		return out, err
	})

	add(srv, s, tool{
		name:        "task_kill",
		description: "End a task, with everything it started. It returns the task's final state. A task that has already finished is left as it is.",
		destructive: true,
		idempotent:  true,
	}, func(ctx context.Context, s *server, in taskIn) (protocol.TaskInfo, error) {
		var info protocol.TaskInfo
		err := s.onDevice(ctx, in.Device, func(sess *client.Session) (err error) {
			info, err = sess.TaskKill(ctx, in.TaskID)
			return err
		})
		return info, err
	})

	add(srv, s, tool{
		name:        "task_list",
		description: "List a device's tasks, the newest first, with the state of each. Every command is a task, so this shows what exec and task_start started, whoever started it.",
		readOnly:    true,
	}, func(ctx context.Context, s *server, in deviceArg) ([]protocol.TaskInfo, error) {
		var tasks []protocol.TaskInfo
		err := s.onDevice(ctx, in.Device, func(sess *client.Session) (err error) {
			tasks, err = sess.TaskList(ctx)
			return err
		})
		if tasks == nil {
			tasks = []protocol.TaskInfo{}
		}
		return tasks, err
	})
}

// taskStartIn is what task_start takes.
type taskStartIn struct {
	deviceArg
	runArgs
	Stdin bool `json:"stdin,omitempty" jsonschema:"give the task a stdin for task_write to feed; without it the task reads end-of-file at once"`
	TTY   bool `json:"tty,omitempty" jsonschema:"run the task on a pseudo-terminal; pty_open is the same, with the terminal tools"`
	// Cols and Rows are the terminal's size, with tty. Zero means the
	// device's default.
	Cols int `json:"cols,omitempty" jsonschema:"the terminal's width in columns; 0 means 80"`
	Rows int `json:"rows,omitempty" jsonschema:"the terminal's height in rows; 0 means 24"`
}

// taskStatusIn is what task_status takes.
type taskStatusIn struct {
	taskIn
	WaitS *float64 `json:"wait_s,omitempty" jsonschema:"how long to wait for the task to finish before answering with it as running, in seconds; the default is 0, answer at once, and the most is 300"`
}

// taskOutputIn is what task_output takes.
type taskOutputIn struct {
	taskIn
	Stream   string   `json:"stream,omitempty" jsonschema:"\"stdout\" (the default), \"stderr\", or \"tty\" for a task on a terminal"`
	Offset   int64    `json:"offset,omitempty" jsonschema:"the byte offset to read from: 0, or next from the previous read"`
	MaxBytes int      `json:"max_bytes,omitempty" jsonschema:"read at most this many bytes (the default is 64 KiB and the most is 384 KiB)"`
	WaitS    *float64 `json:"wait_s,omitempty" jsonschema:"how long to wait for output when there is none at offset, in seconds; the default is 0, answer at once, and the most is 300"`
	Raw      bool     `json:"raw,omitempty" jsonschema:"give data_base64, the exact bytes, rather than data as text"`
}

// taskWriteIn is what task_write takes.
type taskWriteIn struct {
	taskIn
	Data       string `json:"data,omitempty" jsonschema:"what to write, as text"`
	DataBase64 string `json:"data_base64,omitempty" jsonschema:"what to write, as base64, when it is not text"`
	// Close gives the task the end of its input, after what is written.
	Close bool `json:"close,omitempty" jsonschema:"close the task's stdin once this is written (or at once, with nothing to write): the end of its input, which releases a program that reads its input to the last, such as sort or wc"`
}

// piece shapes one read of a stream.
func piece(taskID, stream string, res protocol.TaskOutputResult, raw bool) outputData {
	if stream == "" {
		stream = protocol.StreamStdout
	}
	out := outputData{TaskID: taskID, Stream: stream, Start: res.Start, Next: res.Next, Reset: res.Reset, EOF: res.EOF}
	if raw {
		out.DataBase64 = encodeBase64(res.Data)
		return out
	}
	decoded := client.Decode(res.Data)
	out.Data, out.Encoding = decoded.Text, decoded.Encoding
	return out
}

// startOnly is Exec for a call that will not wait at all. Exec takes a zero
// wait as its default, so the task is started here, and what it has written
// by then is gathered as Exec does.
func startOnly(ctx context.Context, sess *client.Session, req protocol.TaskStartRequest) (client.ExecResult, error) {
	if req.Env == nil {
		req.Env = map[string]string{}
	}
	started, err := sess.TaskStart(ctx, req)
	if err != nil {
		return client.ExecResult{}, err
	}
	if started.Task.Status == protocol.StatusFinished {
		return resultOf(started.Task, started.Output), nil
	}
	// The task runs on. Its output so far may be beyond reading for a
	// moment, which must not fail the call: the task exists, and its output
	// can be read later.
	var out protocol.InlineOutput
	for _, st := range []struct {
		stream string
		into   *protocol.Truncated
	}{{protocol.StreamStdout, &out.Stdout}, {protocol.StreamStderr, &out.Stderr}} {
		c, err := sess.TaskOutput(ctx, started.Task.ID, st.stream, 0, req.InlineBytes, 0)
		if err != nil {
			return resultOf(started.Task, nil), nil
		}
		st.into.Data, st.into.Total = c.Data, c.Next
	}
	return resultOf(started.Task, &out), nil
}

// resultOf shapes a task's state and output as Exec reports them: handed
// off while it runs, its outcome once it has finished.
func resultOf(task protocol.TaskInfo, out *protocol.InlineOutput) client.ExecResult {
	res := client.ExecResult{
		Outcome: task.Outcome, TaskID: task.ID, ExitCode: task.ExitCode, TimedOut: task.TimedOut, Task: task,
		Stdout: client.Decoded{Encoding: "utf-8"}, Stderr: client.Decoded{Encoding: "utf-8"},
	}
	end := time.Now()
	if task.Status == protocol.StatusFinished {
		if !task.FinishedAt.IsZero() {
			end = task.FinishedAt
		}
	} else {
		res.Outcome, res.Handoff = client.OutcomeHandoff, true
	}
	if !task.StartedAt.IsZero() && end.After(task.StartedAt) {
		res.DurationMS = end.Sub(task.StartedAt).Milliseconds()
	}
	if out != nil {
		res.Stdout, res.Stderr = client.Decode(out.Stdout.Data), client.Decode(out.Stderr.Data)
		res.StdoutNext, res.StderrNext = out.Stdout.Total, out.Stderr.Total
		res.Truncated = out.Stdout.Truncated || out.Stderr.Truncated
	}
	return res
}
