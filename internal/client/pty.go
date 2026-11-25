package client

import (
	"context"
	"encoding/json"
	"time"

	"tailpaw/internal/protocol"
)

// A terminal is a task on a pseudo-terminal: task.start with "tty": true.
// Its output is one stream, "tty", in the device's encoding and with the
// escape sequences a program that believes in a terminal emits; its input
// goes through the terminal, so a line ends with a carriage return rather
// than a newline. These calls are the terminal in those terms.

// PTYOptions describe a terminal to open on a device.
type PTYOptions struct {
	// Command is what the device's shell is given. Empty starts the
	// shell itself, for an interactive session.
	Command string
	// Shell is one of the device's shells; empty means its default.
	Shell string
	// Dir is the working directory. Empty means the agent's.
	Dir string
	Env map[string]string
	// Encoding is "system" (the device's own, the default) or "utf8", as
	// for ExecOptions. It changes nothing when Command is empty: the shell
	// decides its own encoding.
	Encoding string
	Cols     int // below 1 means 80
	Rows     int // below 1 means 24
	// Timeout ends the terminal once it has run this long. Zero means the
	// device's default, which is an hour.
	Timeout time.Duration
}

// PtyOpen opens a terminal on the device and returns its task, running.
// Nothing waits for it: a terminal ends when its program exits or when
// PtyClose is called. Its id is the task id.
func (s *Session) PtyOpen(ctx context.Context, o PTYOptions) (protocol.TaskStartResult, error) {
	req := protocol.TaskStartRequest{
		Command: o.Command, Shell: o.Shell, Dir: o.Dir, Env: o.Env, Encoding: o.Encoding, TTY: true,
		Cols: o.Cols, Rows: o.Rows, TimeoutS: seconds(o.Timeout),
	}
	if req.Env == nil {
		req.Env = map[string]string{}
	}
	var res protocol.TaskStartResult
	err := s.call(ctx, protocol.MethodTaskStart, req, &res)
	return res, err
}

// PtyRead reads a terminal's output from an offset, waiting up to wait
// for more when there is none at that offset. Data is as the device
// produced it, escape sequences included; ANSIFilter and Decode turn it
// into text.
func (s *Session) PtyRead(ctx context.Context, id string, offset int64, maxBytes int, wait time.Duration) (protocol.TaskOutputResult, error) {
	var res protocol.TaskOutputResult
	err := s.call(ctx, protocol.MethodTaskOutput, protocol.TaskOutputRequest{
		ID: id, Stream: protocol.StreamTTY, Offset: offset, MaxBytes: maxBytes, WaitS: seconds(wait),
	}, &res)
	return res, err
}

// PtyWrite sends input to a terminal.
func (s *Session) PtyWrite(ctx context.Context, id string, data []byte) (int, error) {
	var res protocol.TaskWriteResult
	err := s.call(ctx, protocol.MethodTaskWrite, protocol.TaskWriteRequest{ID: id, Data: data}, &res)
	return res.Written, err
}

// PtyResize changes a terminal's size, in columns and rows.
func (s *Session) PtyResize(ctx context.Context, id string, cols, rows int) error {
	var res json.RawMessage
	return s.call(ctx, protocol.MethodTaskResize, protocol.TaskResizeRequest{ID: id, Cols: cols, Rows: rows}, &res)
}

// PtyClose ends a terminal, with everything it started, and returns its
// final state.
func (s *Session) PtyClose(ctx context.Context, id string) (protocol.TaskInfo, error) {
	var info protocol.TaskInfo
	err := s.call(ctx, protocol.MethodTaskKill, protocol.TaskKillRequest{ID: id}, &info)
	return info, err
}

// ansPendingMax bounds what ANSIFilter holds back for an escape sequence
// that never ends, which a program writing binary data to a terminal can
// produce.
const ansPendingMax = 4096

// ANSIFilter strips the terminal escape sequences from a stream of output
// as it arrives, in any number of pieces: a sequence cut between two
// pieces is held back until it is complete. What comes out is the text a
// person would read on the terminal, line by line, with no cursor
// movement, colors or window titles in it.
//
// It is a filter for reading a program's output, not a terminal: it does
// not move text around when the cursor does, so a full-screen program
// such as vim comes out as what it drew, in the order it drew it.
type ANSIFilter struct {
	pending []byte // the start of a sequence that is not complete yet
}

// Feed hands b to the filter and returns the text in it.
func (f *ANSIFilter) Feed(b []byte) []byte {
	buf := append(f.pending, b...)
	f.pending = nil
	out := make([]byte, 0, len(buf))
	i := 0
	for i < len(buf) {
		c := buf[i]
		if c != 0x1b {
			out = append(out, c)
			i++
			continue
		}
		next, done := escapeLen(buf[i:])
		switch {
		case done:
			i += next
		case len(buf[i:]) <= ansPendingMax:
			f.pending = buf[i:] // waiting for the rest of it
			i = len(buf)
		default:
			// No end in sight: this is not a sequence, only a stray ESC.
			out = append(out, c)
			i++
		}
	}
	return out
}

// Flush returns what is held back, for the end of a stream: a sequence
// that never completed is a stray escape after all.
func (f *ANSIFilter) Flush() []byte {
	p := f.pending
	f.pending = nil
	return p
}

// escapeLen is the length of the escape sequence at the start of b, which
// begins with ESC. done is false when b holds only the start of one.
func escapeLen(b []byte) (n int, done bool) {
	if len(b) < 2 {
		return 0, false
	}
	switch k := b[1]; {
	case k == '[': // CSI: parameters, then intermediates, then one final byte
		j := 2
		for j < len(b) && b[j] >= 0x20 && b[j] <= 0x3f {
			j++
		}
		if j >= len(b) {
			return 0, false
		}
		if b[j] < 0x40 || b[j] > 0x7e {
			return 1, true // a malformed one: drop the ESC and go on
		}
		return j + 1, true
	case k == ']' || k == 'P' || k == 'X' || k == '^' || k == '_':
		// OSC, DCS, SOS, PM and APC: a string that ends with BEL or with
		// ESC \, and may contain anything, ESC included.
		for j := 2; j < len(b); j++ {
			if b[j] == 0x07 {
				return j + 1, true
			}
			if b[j] == 0x1b {
				if j+1 >= len(b) {
					return 0, false
				}
				if b[j+1] == '\\' {
					return j + 2, true
				}
			}
		}
		return 0, false
	case k == '(' || k == ')' || k == '*' || k == '+': // a character set is designated
		if len(b) < 3 {
			return 0, false
		}
		return 3, true
	default: // ESC and one more byte, such as a CSI-less cursor command
		return 2, true
	}
}

// StripANSI is ANSIFilter for output that is all here: a one-off piece
// of a terminal's output, such as one task.output result.
func StripANSI(b []byte) []byte {
	var f ANSIFilter
	return append(f.Feed(b), f.Flush()...)
}
