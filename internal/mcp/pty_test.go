package mcp

import (
	"encoding/base64"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"tailpaw/internal/client"
	"tailpaw/internal/protocol"
	"tailpaw/internal/testutil"
)

// termShell is the shell the terminal test drives, and what names it for an
// interactive session: cmd on Windows, sh elsewhere.
func termShell() string {
	if runtime.GOOS == "windows" {
		return "cmd"
	}
	return "sh"
}

// TestStrip is the escape-sequence filter over bytes made up for it. What
// comes out is what a terminal shows, with none of what colors, moves the
// cursor or names the window; a sequence that arrives cut in two is held
// back until it is whole, and one that never ends is text after all.
func TestStrip(t *testing.T) {
	s := &server{terms: map[string]*terminal{}}
	var next int64 // where the stream was read to
	read := func(data string, eof bool) string {
		t.Helper()
		res := protocol.TaskOutputResult{Data: []byte(data), Start: next, Next: next + int64(len(data)), EOF: eof}
		next = res.Next
		return string(s.strip("t", res))
	}
	// A color sequence arrives cut in two.
	if got := read("ok\x1b[3", false); got != "ok" {
		t.Errorf("the first piece came out as %q, want %q", got, "ok")
	}
	if got := read("2mred\x1b[0m\r\n\x1b]0;title\x07end", false); got != "red\r\nend" {
		t.Errorf("the second piece came out as %q", got)
	}
	// A read that does not go on where the last one ended starts over:
	// nothing held back from elsewhere is mixed into it.
	earlier := protocol.TaskOutputResult{Data: []byte("elsewhere"), Start: 6, Next: 15}
	if got := string(s.strip("t", earlier)); got != "elsewhere" {
		t.Errorf("a read from elsewhere came out as %q", got)
	}
	// At the end of the stream, a sequence that never completed is a stray
	// escape after all.
	last := protocol.TaskOutputResult{Data: []byte("fin\x1b[1"), Start: 15, Next: 20, EOF: true}
	if got := string(s.strip("t", last)); got != "fin\x1b[1" {
		t.Errorf("the last piece came out as %q", got)
	}
	// Streams read whole, each from its start: a cleared screen and a cursor
	// move, an escape before one byte, and a string that ends with ESC
	// backslash.
	for _, tc := range []struct{ in, want string }{
		{"\x1b[2J\x1b[Hhello\x1bMworld", "helloworld"},
		{"\x1bZplain", "plain"},
		{"\x1bP0;1|2/\x1b\\after", "after"},
	} {
		s.forgetTerminal("t")
		next = 0
		if got := read(tc.in, true); got != tc.want {
			t.Errorf("%q came out as %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestTerminal drives a real terminal on the device. It needs a shell that
// insists on one, so it runs only when asked.
func TestTerminal(t *testing.T) {
	if os.Getenv("TAILPAW_TEST_PTY") == "" {
		t.Skip("set TAILPAW_TEST_PTY=1 to drive a real terminal")
	}
	b := newBench(t, testutil.Options{})
	cs := run(t, b.server()).connect("")

	// A command on a terminal.
	var opened protocol.TaskStartResult
	ask(t, cs, "pty_open", map[string]any{"command": "echo hi", "shell": termShell(), "cols": 100, "rows": 30}).into(t, &opened)
	if !opened.Task.TTY || opened.Task.ID == "" || opened.Output != nil {
		t.Fatalf("pty_open = %+v", opened)
	}
	id := opened.Task.ID

	// What it wrote, to the end of the stream, with none of what the
	// terminal added.
	toEnd := func(string) bool { return false }
	if text, _ := readTerminal(t, cs, id, 0, toEnd); !strings.Contains(text, "hi") {
		t.Fatalf("the terminal wrote %q, want hi in it", text)
	}
	// And as the bytes themselves.
	var raw outputData
	ask(t, cs, "pty_read", map[string]any{"task_id": id, "raw": true}).into(t, &raw)
	if bytes, err := base64.StdEncoding.DecodeString(raw.DataBase64); err != nil || !strings.Contains(string(bytes), "hi") || raw.Data != "" {
		t.Errorf("pty_read raw = %+v (%q, %v)", raw, bytes, err)
	}

	// One that has ended takes no more input, and has no size left to change.
	// The device is vague about the second: it says that resizing is
	// unsupported on its platform, where it means that the terminal is gone.
	ask(t, cs, "pty_write", map[string]any{"task_id": id, "data": "late\r"}).failure(t, client.ErrRemote)
	ended := ask(t, cs, "pty_resize", map[string]any{"task_id": id, "cols": 120, "rows": 40})
	ended.failure(t, client.ErrRemote)
	if !strings.Contains(ended.Error.Message, "unsupported") {
		t.Errorf("resizing an ended terminal = %+v", ended.Error)
	}
	var final protocol.TaskInfo
	ask(t, cs, "pty_close", map[string]any{"task_id": id}).into(t, &final)
	if final.Status != protocol.StatusFinished || final.Outcome != protocol.OutcomeSuccess {
		t.Errorf("pty_close = %+v", final)
	}
	ask(t, cs, "pty_close", map[string]any{"task_id": id}).into(t, &final)

	// An interactive shell, driven in steps: waited for its prompt, typed
	// into, read back, resized and closed.
	ask(t, cs, "pty_open", map[string]any{"command": termShell(), "shell": termShell()}).into(t, &opened)
	shellID := opened.Task.ID
	// The shell says something first: its banner and a prompt.
	prompt := command(">", "$")
	_, offset := readTerminal(t, cs, shellID, 0, func(text string) bool { return strings.Contains(text, prompt) })
	var typed writtenData
	ask(t, cs, "pty_write", map[string]any{"task_id": shellID, "data": "echo typed\r"}).into(t, &typed)
	if typed.Written != len("echo typed\r") {
		t.Errorf("pty_write = %+v", typed)
	}
	// The line as it was typed, and what it printed.
	echoed, _ := readTerminal(t, cs, shellID, offset, func(text string) bool { return strings.Count(text, "typed") >= 2 })
	if strings.Count(echoed, "typed") < 2 {
		t.Fatalf("the shell echoed %q, want the line typed and what it printed", echoed)
	}
	var resized ptyResizeData
	ask(t, cs, "pty_resize", map[string]any{"task_id": shellID, "cols": 120, "rows": 40}).into(t, &resized)
	if resized.Cols != 120 || resized.Rows != 40 {
		t.Errorf("pty_resize = %+v", resized)
	}
	ask(t, cs, "pty_close", map[string]any{"task_id": shellID}).into(t, &final)
	if final.Status != protocol.StatusFinished {
		t.Errorf("pty_close of the shell = %+v", final)
	}
}

// readTerminal reads a terminal from offset until enough says the text so
// far is, or until the stream ends, and returns what it wrote and where the
// next read goes on.
func readTerminal(t *testing.T, cs *mcp.ClientSession, id string, offset int64, enough func(text string) bool) (string, int64) {
	t.Helper()
	var text strings.Builder
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); {
		var out outputData
		ask(t, cs, "pty_read", map[string]any{"task_id": id, "offset": offset, "wait_s": 5}).into(t, &out)
		if out.Stream != protocol.StreamTTY || out.Reset || out.TaskID != id {
			t.Fatalf("pty_read = %+v", out)
		}
		if strings.ContainsRune(out.Data, '\x1b') {
			t.Fatalf("an escape sequence got through: %q", out.Data)
		}
		text.WriteString(out.Data)
		offset = out.Next
		if out.EOF || enough(text.String()) {
			return text.String(), offset
		}
	}
	t.Fatalf("the terminal did not write enough in time; it wrote %q", text.String())
	return "", offset
}
