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
	// handed off. Zero means 10 seconds.
	Wait        time.Duration
	InlineBytes int
}

// ExecResult is what Exec returns. Output is set only when the command
// finished within the wait.
type ExecResult struct {
	Task   protocol.TaskInfo      `json:"task"`
	Output *protocol.InlineOutput `json:"output,omitempty"`
	Stdout Decoded                `json:"stdout"`
	Stderr Decoded                `json:"stderr"`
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
	_ = s.client.reg.Touch(d.Name, upd)               //nolint:errcheck
	_ = s.client.reg.NoteLAN(d.Name, info.LAN.IPs...) //nolint:errcheck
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

// Exec runs a command and waits for it to finish. One still running when
// the wait ends is handed off: it comes back with StatusRunning and keeps
// running on the device, to be followed with TaskGet and TaskOutput.
func (s *Session) Exec(ctx context.Context, command string, opts ExecOptions) (ExecResult, error) {
	req := protocol.TaskStartRequest{
		Command: command, Shell: opts.Shell, Dir: opts.Dir, Env: opts.Env, Encoding: opts.Encoding,
		TimeoutS: seconds(opts.Timeout), InlineBytes: opts.InlineBytes,
	}
	wait := opts.Wait
	if wait <= 0 {
		wait = 10 * time.Second
	}
	req.WaitS = wait.Seconds()
	if opts.Env == nil {
		req.Env = map[string]string{}
	}
	var res protocol.TaskStartResult
	if err := s.call(ctx, protocol.MethodTaskStart, req, &res); err != nil {
		return ExecResult{}, err
	}
	out := ExecResult{Task: res.Task}
	if res.Output != nil {
		out.Output = res.Output
		out.Stdout = Decode(res.Output.Stdout.Data)
		out.Stderr = Decode(res.Output.Stderr.Data)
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

// TaskResize changes the size of a task's terminal.
func (s *Session) TaskResize(ctx context.Context, id string, cols, rows int) error {
	var res json.RawMessage
	return s.call(ctx, protocol.MethodTaskResize, protocol.TaskResizeRequest{ID: id, Cols: cols, Rows: rows}, &res)
}

// Decode turns a command's raw output into text. Lines that are valid
// UTF-8 stay as they are; the rest are GB18030, the encoding of Chinese
// Windows consoles (docs/spikes.md), since a device leaves its code page
// alone unless asked otherwise. The encoding reported is "utf-8",
// "gb18030" or "mixed".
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
		if !utf8.Valid(line) && !validWithDanglingTail(line) {
			kind = "gb18030"
			decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(line)
			if err != nil {
				decoded = line // nothing better than the raw bytes
			}
			line = decoded
		}
		out.Write(line)
		encoding = mergeEncoding(encoding, kind)
	}
	if encoding == "" {
		encoding = "utf-8"
	}
	return Decoded{Text: out.String(), Encoding: encoding}
}

// validWithDanglingTail reports whether line is valid UTF-8 once an
// incomplete final character is ignored: a chunk boundary can cut one.
func validWithDanglingTail(line []byte) bool {
	for trim := 1; trim <= 3 && trim <= len(line); trim++ {
		if utf8.Valid(line[:len(line)-trim]) {
			return true
		}
	}
	return false
}

func mergeEncoding(a, b string) string {
	switch {
	case a == "", a == b:
		return b
	default:
		return "mixed"
	}
}
