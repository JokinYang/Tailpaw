package client

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"

	"tailpaw/internal/protocol"
	"tailpaw/internal/registry"
)

// Decoded is a command's output as text, with the encoding it took.
type Decoded struct {
	Text     string `json:"text"`
	Encoding string `json:"encoding"`
}

// ExecOptions tune Exec.
type ExecOptions struct {
	Shell string
	Dir   string
	Env   map[string]string
	// Encoding is one of the protocol's Encoding values: "system", the
	// device's own, or "utf8", which on Windows makes native tools
	// speak English rather than the user's language.
	Encoding string
	Timeout  time.Duration // 0 → the device's default
	// Wait is how long to wait for the command to finish before it is
	// handed off. Zero means 10 seconds; below zero means not at all, so
	// that a command that will not finish comes back running at once.
	Wait        time.Duration
	InlineBytes int
}

// defaultExecWait is how long Exec waits for a command when not told.
const defaultExecWait = 10 * time.Second

// OutcomeHandoff is ExecResult.Outcome for a command that was handed off.
const OutcomeHandoff = "handoff"

// ExecResult is what Exec returns, shaped for a program to act on: an AI
// agent reads it and decides what to do next.
type ExecResult struct {
	// Outcome is one of the protocol's Outcome values once the command
	// has finished (success, error, timeout, killed), and OutcomeHandoff
	// while it runs on.
	Outcome string `json:"outcome"`
	// Handoff says the command did not finish within the wait. It keeps
	// running on the device, unattended: nothing is killed and nothing is
	// started again. Follow it with TaskOutput from StdoutNext and
	// StderrNext, and end it with TaskKill.
	Handoff bool `json:"handoff"`
	// TaskID names the task the command is, to follow, list or end it by.
	TaskID string `json:"task_id,omitempty"`
	// ExitCode is the command's own: nil until it has exited, and after a
	// timeout or a kill.
	ExitCode *int `json:"exit_code,omitempty"`
	// DurationMS is how long the command ran, until it finished or until
	// the wait ended.
	DurationMS int64 `json:"duration_ms"`
	// Stdout and Stderr are what the command wrote, as text. Each names
	// the encoding it took: "utf-8", "gb18030" or "mixed".
	Stdout Decoded `json:"stdout"`
	Stderr Decoded `json:"stderr"`
	// Truncated says the text is not all the command wrote: only the head
	// and the tail of a stream were kept. The rest is still on the device,
	// to read with TaskOutput.
	Truncated bool `json:"truncated"`
	TimedOut  bool `json:"timed_out"`
	// StdoutNext and StderrNext are the byte offsets after the text shown,
	// where the next read of each stream goes on.
	StdoutNext int64 `json:"stdout_next"`
	StderrNext int64 `json:"stderr_next"`
	// Task is the device's own record of the task: its state, times and
	// byte counts.
	Task protocol.TaskInfo `json:"task"`
	// Raw is the output as the device produced it, before decoding.
	Raw *protocol.InlineOutput `json:"-"`
}

// Info describes the device as it is now, and brings what is known about
// the device up to date: a device may have changed its tunnel address,
// gained a public relay or moved on the LAN since it was paired.
func (s *Session) Info(ctx context.Context) (protocol.DeviceInfo, error) {
	var info protocol.DeviceInfo
	if err := s.call(ctx, protocol.MethodDeviceInfo, protocol.DeviceInfoRequest{}, &info); err != nil {
		return info, err
	}
	s.mu.Lock()
	d := s.device
	upd := registry.Update{
		Hostname: info.Hostname,
		WANAddr:  info.Tunnel.WANAddr, LANAddr: info.Tunnel.LANAddr,
		DERPPort: info.LAN.DERPPort, STUNPort: info.LAN.STUNPort, DERPCert: info.Tunnel.DERPCert,
	}
	d.Hostname, d.WANAddr, d.LANAddr = firstNonEmpty(upd.Hostname, d.Hostname), firstNonEmpty(upd.WANAddr, d.WANAddr), firstNonEmpty(upd.LANAddr, d.LANAddr)
	d.DERPPort, d.STUNPort, d.DERPCert = nonZero(upd.DERPPort, d.DERPPort), nonZero(upd.STUNPort, d.STUNPort), firstNonEmpty(upd.DERPCert, d.DERPCert)
	s.device = d
	s.mu.Unlock()
	// The registry is a cache of what the device says; failing to write
	// it is not a reason to fail the call.
	_ = s.client.reg.Touch(d.Name, upd)                //nolint:errcheck
	_ = s.client.reg.MergeLAN(d.Name, info.LAN.IPs...) //nolint:errcheck
	return info, nil
}

func firstNonEmpty(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}

func nonZero(v, fallback int) int {
	if v != 0 {
		return v
	}
	return fallback
}

// Exec runs a command and waits up to opts.Wait for it to finish. One
// still running then is handed off: it comes back with Handoff set and
// what it wrote so far, and keeps running on the device, unattended, to
// be followed with TaskOutput and ended with TaskKill.
func (s *Session) Exec(ctx context.Context, command string, opts ExecOptions) (ExecResult, error) {
	wait := opts.Wait
	switch {
	case wait == 0:
		wait = defaultExecWait
	case wait < 0:
		wait = 0 // asked to come back at once
	}
	req := protocol.TaskStartRequest{
		Command: command, Shell: opts.Shell, Dir: opts.Dir, Env: opts.Env, Encoding: opts.Encoding,
		TimeoutS: seconds(opts.Timeout), InlineBytes: opts.InlineBytes, WaitS: wait.Seconds(),
	}
	if req.Env == nil {
		req.Env = map[string]string{}
	}
	var res protocol.TaskStartResult
	if err := s.call(ctx, protocol.MethodTaskStart, req, &res); err != nil {
		return ExecResult{}, err
	}
	if res.Task.Status == protocol.StatusFinished {
		return execResult(res.Task, res.Output), nil
	}
	// Handed off: bring back what there is so far, so that the caller has
	// it in this round trip and knows where to read on.
	soFar, err := s.inlineSoFar(ctx, res.Task.ID, opts.InlineBytes)
	if err != nil {
		return execResult(res.Task, nil), nil // the task is started; its output can be read later
	}
	return execResult(res.Task, &soFar), nil
}

// execResult shapes a task's state and output for the caller.
func execResult(task protocol.TaskInfo, out *protocol.InlineOutput) ExecResult {
	res := ExecResult{
		Outcome: task.Outcome, TaskID: task.ID, ExitCode: task.ExitCode, TimedOut: task.TimedOut, Task: task,
		Stdout: Decoded{Encoding: "utf-8"}, Stderr: Decoded{Encoding: "utf-8"},
	}
	if task.Status != protocol.StatusFinished {
		res.Outcome, res.Handoff = OutcomeHandoff, true
	}
	end := time.Now()
	if task.Status == protocol.StatusFinished && !task.FinishedAt.IsZero() {
		end = task.FinishedAt
	}
	if !task.StartedAt.IsZero() && end.After(task.StartedAt) {
		res.DurationMS = end.Sub(task.StartedAt).Milliseconds()
	}
	if out != nil {
		res.Raw = out
		res.Stdout, res.Stderr = Decode(out.Stdout.Data), Decode(out.Stderr.Data)
		res.StdoutNext, res.StderrNext = out.Stdout.Total, out.Stderr.Total
		res.Truncated = out.Stdout.Truncated || out.Stderr.Truncated
	}
	return res
}

// inlineSoFar is a running task's output so far, in the shape of an inline
// result.
func (s *Session) inlineSoFar(ctx context.Context, id string, inlineBytes int) (protocol.InlineOutput, error) {
	var out protocol.InlineOutput
	for _, st := range []struct {
		stream string
		into   *protocol.Truncated
	}{{protocol.StreamStdout, &out.Stdout}, {protocol.StreamStderr, &out.Stderr}} {
		c, err := s.TaskOutput(ctx, id, st.stream, 0, inlineBytes, 0)
		if err != nil {
			return out, err
		}
		st.into.Data, st.into.Total = c.Data, c.Next
	}
	return out, nil
}

// seconds is a duration in the protocol's unit.
func seconds(d time.Duration) float64 { return d.Seconds() }

// TaskGet returns a task's state, waiting up to wait for it to finish.
func (s *Session) TaskGet(ctx context.Context, id string, wait time.Duration) (protocol.TaskInfo, error) {
	var info protocol.TaskInfo
	err := s.call(ctx, protocol.MethodTaskGet, protocol.TaskGetRequest{ID: id, WaitS: seconds(wait)}, &info)
	return info, err
}

// TaskStart starts a task and answers at once with its state.
func (s *Session) TaskStart(ctx context.Context, req protocol.TaskStartRequest) (protocol.TaskStartResult, error) {
	var res protocol.TaskStartResult
	err := s.call(ctx, protocol.MethodTaskStart, req, &res)
	return res, err
}

// FollowOutput reads a task's stream from the request's offset and hands
// each piece to fn as text. With follow it keeps reading, waiting up to
// the request's wait between pieces, until the stream ends.
func (s *Session) FollowOutput(ctx context.Context, req protocol.TaskOutputRequest, follow bool, fn func(res protocol.TaskOutputResult, text Decoded) error) error {
	for {
		res, err := s.TaskOutput(ctx, req.ID, req.Stream, req.Offset, req.MaxBytes, time.Duration(req.WaitS*float64(time.Second)))
		if err != nil {
			return err
		}
		if err := fn(res, Decode(res.Data)); err != nil {
			return err
		}
		if res.EOF || !follow {
			return nil
		}
		req.Offset = res.Next
	}
}

// TaskOutput reads a task's stream from an offset, waiting up to wait for
// output when there is none.
func (s *Session) TaskOutput(ctx context.Context, id string, stream string, offset int64, maxBytes int, wait time.Duration) (protocol.TaskOutputResult, error) {
	if stream == "" {
		stream = protocol.StreamStdout
	}
	var res protocol.TaskOutputResult
	err := s.call(ctx, protocol.MethodTaskOutput, protocol.TaskOutputRequest{
		ID: id, Stream: stream, Offset: offset, MaxBytes: maxBytes, WaitS: seconds(wait),
	}, &res)
	return res, err
}

// TaskKill ends a task and returns its final state.
func (s *Session) TaskKill(ctx context.Context, id string) (protocol.TaskInfo, error) {
	var info protocol.TaskInfo
	err := s.call(ctx, protocol.MethodTaskKill, protocol.TaskKillRequest{ID: id}, &info)
	return info, err
}

// TaskList returns the device's tasks, newest first.
func (s *Session) TaskList(ctx context.Context) ([]protocol.TaskInfo, error) {
	var res protocol.TaskListResult
	if err := s.call(ctx, protocol.MethodTaskList, protocol.TaskListRequest{}, &res); err != nil {
		return nil, err
	}
	return res.Tasks, nil
}

// TaskWrite sends bytes to a task's stdin.
func (s *Session) TaskWrite(ctx context.Context, id string, data []byte) (int, error) {
	var res protocol.TaskWriteResult
	err := s.call(ctx, protocol.MethodTaskWrite, protocol.TaskWriteRequest{ID: id, Data: data}, &res)
	return res.Written, err
}

// TaskRemove forgets a finished task.
func (s *Session) TaskRemove(ctx context.Context, id string) error {
	var res json.RawMessage
	return s.call(ctx, protocol.MethodTaskRemove, protocol.TaskRemoveRequest{ID: id}, &res)
}

// TaskCloseInput gives a task EOF on its stdin, for one started with
// Stdin: a program reading a stream to its end, such as one waiting for
// the input it was told to read until it ends, is released by this.
func (s *Session) TaskCloseInput(ctx context.Context, id string) error {
	var res json.RawMessage
	return s.call(ctx, protocol.MethodTaskCloseInput, protocol.TaskCloseInputRequest{ID: id}, &res)
}

// TaskResize changes the size of a task's terminal.
func (s *Session) TaskResize(ctx context.Context, id string, cols, rows int) error {
	var res json.RawMessage
	return s.call(ctx, protocol.MethodTaskResize, protocol.TaskResizeRequest{ID: id, Cols: cols, Rows: rows}, &res)
}

// Decode turns a command's raw output into text. Lines that are valid
// UTF-8 stay as they are; the rest are GB18030, the encoding of Chinese
// Windows consoles (docs/spikes.md), since a device leaves its code page
// alone unless asked otherwise.
//
// The encoding reported is "utf-8" or "gb18030": the one the lines that
// needed one took. A line of plain ASCII reads the same in both and decides
// nothing, so what a Chinese Windows prints, GB18030 with ASCII lines in
// between, is reported as gb18030. "mixed" is for lines that are the one
// and lines that are the other, which no single encoding reads right.
func Decode(b []byte) Decoded {
	var out bytes.Buffer
	encoding := ""
	rest := b
	for len(rest) > 0 {
		line := rest
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			line, rest = rest[:i+1], rest[i+1:]
		} else {
			rest = nil
		}
		kind := "utf-8"
		if !utf8.Valid(line) && !endsMidCharacter(line) {
			kind = "gb18030"
			decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(line)
			if err != nil {
				decoded = line // nothing better than the raw bytes
			}
			line = decoded
		} else if isASCII(line) {
			kind = ""
		}
		out.Write(line)
		encoding = mergeEncoding(encoding, kind)
	}
	if encoding == "" {
		encoding = "utf-8"
	}
	return Decoded{Text: out.String(), Encoding: encoding}
}

// isASCII reports whether line is plain ASCII, the same in every encoding
// here.
func isASCII(line []byte) bool {
	for _, c := range line {
		if c >= 0x80 {
			return false
		}
	}
	return true
}

// endsMidCharacter reports whether line is UTF-8 but for the beginning of
// a character at its end, whose rest is not there. A stream ends that way
// when its program was cut off as it wrote; a page of one no longer does,
// since what is still being written is kept back until it is whole. The
// beginning has to be one in UTF-8: GB18030 ends a character with a byte
// that would begin one in UTF-8, and "done:中" is not UTF-8 with a piece
// missing off its end.
func endsMidCharacter(line []byte) bool {
	for k := 1; k <= 3 && k < len(line); k++ {
		c := line[len(line)-k]
		if c < 0x80 {
			return false // plain ASCII, which is whole
		}
		if c < 0xC2 {
			continue // the continuation of a character begun before, or no beginning UTF-8 has
		}
		want := 2
		if c >= 0xF0 {
			want = 4
		} else if c >= 0xE0 {
			want = 3
		}
		return k < want && utf8.Valid(line[:len(line)-k])
	}
	return false
}

// mergeEncoding is the encoding of two pieces of output together: one of
// them says nothing (""), the same two stay what they are, and two
// different ones are "mixed".
func mergeEncoding(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "", a == b:
		return a
	default:
		return "mixed"
	}
}
