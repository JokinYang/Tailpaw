package mcp

import (
	"context"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"tailpaw/internal/client"
	"tailpaw/internal/protocol"
)

// A terminal is a task on a pseudo-terminal. Its output is one stream, tty,
// with the escape sequences a program that believes in a terminal emits; its
// input goes through the terminal, so a line ends with a carriage return.

// terminal is what pty_read keeps for one terminal between its reads: the
// filter that strips escape sequences, and how far into the stream that
// filter has seen.
type terminal struct {
	mu     sync.Mutex
	filter client.ANSIFilter
	fed    int64
}

// ptyOpenIn is what pty_open takes.
type ptyOpenIn struct {
	deviceArg
	Command  string            `json:"command,omitempty" jsonschema:"the command line for the device's shell, on a terminal; at most 8 KiB. Empty runs the device's default shell itself, waiting for what is typed: an interactive session"`
	Shell    string            `json:"shell,omitempty" jsonschema:"one of the shells device_info lists for the device (pwsh, cmd or sh); empty means its default"`
	Dir      string            `json:"dir,omitempty" jsonschema:"the working directory on the device; empty means the agent's own"`
	Env      map[string]string `json:"env,omitempty" jsonschema:"environment variables, on top of the agent's"`
	TimeoutS *float64          `json:"timeout_s,omitempty" jsonschema:"end the terminal once it has run this many seconds; empty means the device's default, which is an hour"`
	// Cols and Rows are the terminal's size; zero means the device's
	// default.
	Cols int `json:"cols,omitempty" jsonschema:"the terminal's width in columns; 0 means 80"`
	Rows int `json:"rows,omitempty" jsonschema:"the terminal's height in rows; 0 means 24"`
}

// ptyReadIn is what pty_read takes.
type ptyReadIn struct {
	taskIn
	Offset   int64    `json:"offset,omitempty" jsonschema:"the byte offset to read from: 0, or next from the previous read"`
	MaxBytes int      `json:"max_bytes,omitempty" jsonschema:"read at most this many bytes (the default is 64 KiB and the most is 384 KiB)"`
	WaitS    *float64 `json:"wait_s,omitempty" jsonschema:"how long to wait for output when there is none at offset, in seconds; the default is 0, answer at once, and the most is 300"`
	// StripANSI removes terminal escape sequences from data. It is true
	// when left out, which a plain bool could not tell from false.
	StripANSI *bool `json:"strip_ansi,omitempty" jsonschema:"strip colors, cursor movement and window titles from data (the default: true)"`
	Raw       bool  `json:"raw,omitempty" jsonschema:"give data_base64, the exact bytes, rather than data as text"`
}

// ptyWriteIn is what pty_write takes.
type ptyWriteIn struct {
	taskIn
	Data       string `json:"data,omitempty" jsonschema:"what to type, as text. A line is submitted with a carriage return, \"\\r\": a terminal does not take a newline for Enter"`
	DataBase64 string `json:"data_base64,omitempty" jsonschema:"what to type, as base64, when it is not text"`
}

// ptyResizeIn is what pty_resize takes.
type ptyResizeIn struct {
	taskIn
	Cols int `json:"cols" jsonschema:"the new width in columns, 1 or more"`
	Rows int `json:"rows" jsonschema:"the new height in rows, 1 or more"`
}

// ptyResizeData is what pty_resize returns.
type ptyResizeData struct {
	TaskID string `json:"task_id"`
	Cols   int    `json:"cols" jsonschema:"the terminal's width in columns, as it is now"`
	Rows   int    `json:"rows" jsonschema:"the terminal's height in rows, as it is now"`
}

func addPtyTools(srv *mcp.Server, s *server) {
	add(srv, s, tool{
		name: "pty_open",
		description: "Open a terminal on a device and return at once with its task id: the command runs on a pseudo-terminal, so a program that insists on one works, and an interactive shell can be driven in steps. " +
			"Drive it with pty_write (a line is submitted with \"\\r\"), follow it with pty_read and resize it with pty_resize; it ends when its command exits, when pty_close is called, or at timeout_s. " +
			"Without a command, the device's shell itself runs there, waiting for what is typed. " +
			"For a program that reads a line at a time, task_start with stdin true and task_write are simpler.",
		destructive: true,
	}, func(ctx context.Context, s *server, in ptyOpenIn) (protocol.TaskStartResult, error) {
		// No command is the shell itself, waiting for input.
		if len(in.Command) > maxCommand {
			return protocol.TaskStartResult{}, refused("put a longer script in a file and run that",
				"the command is %d bytes; it must be at most %d", len(in.Command), maxCommand)
		}
		opts, err := commandArgs{Shell: in.Shell, Dir: in.Dir, Env: in.Env, TimeoutS: in.TimeoutS}.options()
		if err != nil {
			return protocol.TaskStartResult{}, err
		}
		if in.Cols < 0 || in.Rows < 0 {
			return protocol.TaskStartResult{}, invalid("cols and rows must not be negative")
		}
		var res protocol.TaskStartResult
		err = s.onDevice(ctx, in.Device, func(sess *client.Session) (err error) {
			res, err = sess.PtyOpen(ctx, client.PTYOptions{
				Command: in.Command, Shell: opts.Shell, Dir: opts.Dir, Env: opts.Env,
				Cols: in.Cols, Rows: in.Rows, Timeout: opts.Timeout,
			})
			return err
		})
		return res, err
	})

	add(srv, s, tool{
		name:        "pty_read",
		description: "Read a terminal's output from an offset, as text with its escape sequences stripped (colors, cursor movement, window titles), so that what comes back is what a person would read. raw gives the exact bytes as data_base64 instead. Read on from data.next until data.eof is true; with wait_s the call waits for output when there is none.",
		readOnly:    true,
	}, func(ctx context.Context, s *server, in ptyReadIn) (outputData, error) {
		if err := nonNegative("wait_s", in.WaitS); err != nil {
			return outputData{}, err
		}
		if in.Offset < 0 {
			return outputData{}, invalid("offset must not be negative")
		}
		strip := in.StripANSI == nil || *in.StripANSI
		var out outputData
		err := s.onDevice(ctx, in.Device, func(sess *client.Session) (err error) {
			var res protocol.TaskOutputResult
			res, err = sess.PtyRead(ctx, in.TaskID, in.Offset, sized(in.MaxBytes, defaultRead, maxRead), min(seconds(in.WaitS, 0), maxWait))
			if err != nil {
				return err
			}
			if strip && !in.Raw {
				res.Data = s.strip(in.TaskID, res)
			}
			out = piece(in.TaskID, protocol.StreamTTY, res, in.Raw)
			if res.EOF {
				s.forgetTerminal(in.TaskID)
			}
			return nil
		})
		return out, err
	})

	add(srv, s, tool{
		name:        "pty_write",
		description: "Type into a terminal. Text goes through the terminal as typed, so submit a line with a carriage return (\"\\r\"), not a newline. For Ctrl-C and the like, use the control character (\"\\u0003\").",
		destructive: true,
	}, func(ctx context.Context, s *server, in ptyWriteIn) (writtenData, error) {
		data, err := content(in.Data, in.DataBase64)
		if err != nil {
			return writtenData{}, err
		}
		var out writtenData
		err = s.onDevice(ctx, in.Device, func(sess *client.Session) (err error) {
			out.Written, err = sess.PtyWrite(ctx, in.TaskID, data)
			return err
		})
		return out, err
	})

	add(srv, s, tool{
		name:        "pty_resize",
		description: "Change a terminal's size, in columns and rows. Programs that draw redraw to the new size.",
		idempotent:  true,
	}, func(ctx context.Context, s *server, in ptyResizeIn) (ptyResizeData, error) {
		if in.Cols < 1 || in.Rows < 1 {
			return ptyResizeData{}, invalid("cols and rows must be 1 or more")
		}
		err := s.onDevice(ctx, in.Device, func(sess *client.Session) error {
			return sess.PtyResize(ctx, in.TaskID, in.Cols, in.Rows)
		})
		if err != nil {
			return ptyResizeData{}, err
		}
		return ptyResizeData{TaskID: in.TaskID, Cols: in.Cols, Rows: in.Rows}, nil
	})

	add(srv, s, tool{
		name:        "pty_close",
		description: "End a terminal, with everything it started, and return its final state. One that has already ended is left as it is.",
		destructive: true,
		idempotent:  true,
	}, func(ctx context.Context, s *server, in taskIn) (protocol.TaskInfo, error) {
		var info protocol.TaskInfo
		err := s.onDevice(ctx, in.Device, func(sess *client.Session) (err error) {
			info, err = sess.PtyClose(ctx, in.TaskID)
			return err
		})
		if err == nil {
			s.forgetTerminal(in.TaskID)
		}
		return info, err
	})
}

// strip is one piece of a terminal's output without its escape sequences.
// The filter is kept for the terminal between reads, so that a sequence cut
// between two pieces is held back until it is complete.
func (s *server) strip(id string, res protocol.TaskOutputResult) []byte {
	term := s.terminal(id)
	term.mu.Lock()
	defer term.mu.Unlock()
	if res.Start != term.fed {
		// This read does not go on where the last one ended, so what was
		// held back belongs to another place in the stream.
		term.filter, term.fed = client.ANSIFilter{}, res.Start
	}
	text := term.filter.Feed(res.Data)
	term.fed = res.Next
	if res.EOF {
		// The stream is over: a sequence that never completed was a stray
		// escape after all.
		text = append(text, term.filter.Flush()...)
	}
	return text
}

// terminal returns the state kept for a terminal, making it if need be. Only
// pty_read's goroutine for that terminal uses it, one at a time.
func (s *server) terminal(id string) *terminal {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.terms == nil {
		s.terms = map[string]*terminal{}
	}
	term := s.terms[id]
	if term == nil {
		term = &terminal{}
		s.terms[id] = term
	}
	return term
}

// forgetTerminal drops what was kept for a terminal that is done with.
func (s *server) forgetTerminal(id string) {
	s.mu.Lock()
	delete(s.terms, id)
	s.mu.Unlock()
}
