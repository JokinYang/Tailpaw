package agent

import (
	"bytes"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"tailpaw/internal/protocol"
	"tailpaw/internal/tasks"
)

// TestDanglingUTF8: how many bytes at the end of a page are the beginning
// of a character whose rest is yet to come.
func TestDanglingUTF8(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want int
	}{
		{"nothing", "", 0},
		{"plain ASCII", "abc", 0},
		{"whole characters", "中文 ok", 0},
		{"one byte of three", "a\xe4", 1},
		{"two bytes of three", "中\xe4\xb8", 2},
		{"three bytes of four", "a\xf0\x9f\x98", 3},
		{"a whole character of four", "a\xf0\x9f\x98\x80", 0},
		{"a byte that begins nothing in UTF-8", "a\xff", 0},
		// In GB18030 the last byte of a character is as often one that
		// would begin a character in UTF-8: 中 is d6 d0. What comes before
		// is not UTF-8, so the bytes are left for what they are.
		{"the second half of a GB18030 character", "done:\xd6\xd0", 0},
		{"only a continuation byte", "\xb8", 0},
	} {
		if got := danglingUTF8([]byte(tc.in)); got != tc.want {
			t.Errorf("%s: dangling = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// TestLineEndCharStart is where a piece of output cut in the middle of a
// stream ends, and begins again, so that it reads whole: after a line
// near the cut, or on the edge of a character where there is none that
// near.
func TestLineEndCharStart(t *testing.T) {
	const line = 101 // a hundred characters and a newline
	many := strings.Repeat(strings.Repeat("x", 100)+"\n", 300)
	// Two bytes into a line, and the line end just before is near enough.
	if got := lineEnd([]byte(many), 20000); got != 19998 {
		t.Errorf("a line end near the cut: lineEnd = %d, want 19998", got)
	}
	// Near is within lineSlack: one byte beyond it is not, and the cut
	// stays where it is, on a character.
	far := []byte(strings.Repeat("y", 500) + "\n" + strings.Repeat("x", lineSlack+500))
	if got := lineEnd(far, len(far)); got != len(far) {
		t.Errorf("a line end too far back: lineEnd = %d, want %d", got, len(far))
	}
	near := []byte(strings.Repeat("y", 10) + "\n" + strings.Repeat("x", lineSlack-1))
	if got := lineEnd(near, len(near)); got != 11 {
		t.Errorf("a line end exactly lineSlack back: lineEnd = %d, want 11", got)
	}
	// Half a character at the cut is left for the next page.
	if got := lineEnd([]byte(strings.Repeat("a", 300)+"\xe4\xb8\xad ok"), 302); got != 300 {
		t.Errorf("half a character at the cut: lineEnd = %d, want 300", got)
	}
	// Never nothing: a page has a first character to give, whole, even
	// when that character is longer than the page.
	if got := lineEnd([]byte("中文"), 2); got != 3 {
		t.Errorf("a page shorter than its first character: lineEnd = %d, want 3", got)
	}
	if got := lineEnd([]byte("中"), 1); got != 3 {
		t.Errorf("a page of one byte: lineEnd = %d, want 3", got)
	}
	// A character still being written goes as far as it has come.
	if got := lineEnd([]byte("\xe4\xb8"), 2); got != 2 {
		t.Errorf("half a character and nothing after: lineEnd = %d, want 2", got)
	}
	if got := charStart([]byte("\xb8\xad ok")); got != 2 {
		t.Errorf("the edge of the character begun before = %d, want 2", got)
	}
	if got := charStart([]byte("ok")); got != 0 {
		t.Errorf("a piece that begins on a character = %d, want 0", got)
	}
}

// cjkTask starts, through the subsystem as a client does, a task that
// prints lines of Chinese characters as UTF-8, waits for it to finish and
// returns the task and what it printed: each line is ten characters and a
// newline, 31 bytes.
func cjkTask(t *testing.T, a *Agent, conn *protocol.Conn, lines int) (*tasks.Task, string) {
	t.Helper()
	text := strings.Repeat(strings.Repeat("中", 10)+"\n", lines)
	req := protocol.TaskStartRequest{
		Command:  "[Console]::Out.Write(('中' * 10 + [char]10) * " + strconv.Itoa(lines) + ")",
		Shell:    "pwsh",
		Encoding: protocol.EncodingUTF8,
		WaitS:    20,
	}
	if runtime.GOOS != "windows" {
		req = protocol.TaskStartRequest{Command: "printf '" + strings.Repeat("中中中中中中中中中中\n", lines) + "'", Encoding: protocol.EncodingUTF8, WaitS: 20}
	}
	started := rpc[protocol.TaskStartRequest, protocol.TaskStartResult](t, conn, protocol.MethodTaskStart, req)
	task, ok := a.tasks.Get(tasks.ID(started.Task.ID))
	if !ok {
		t.Fatalf("the task that prints is not there: %+v", started.Task)
	}
	if started.Task.Status != protocol.StatusFinished {
		t.Fatalf("the task that prints did not finish: %+v", started.Task)
	}
	if got := task.Length(tasks.Stdout); got != int64(len(text)) {
		t.Fatalf("the task wrote %d bytes, want the %d of %d lines: %q", got, len(text), lines, task.Read(tasks.Stdout, 0, 0).Data)
	}
	return task, text
}

// TestOutputIsCutWhereTextReadsWhole is paging and cutting output that is
// not ASCII. A page used to be cut at max_bytes wherever that fell:
// inside a line, and inside a character. Whoever reads text by the line,
// to tell UTF-8 from GB18030, then took half a line for a whole one and
// half a character for a whole one, and read the rest of that line wrong.
// A page now ends after a line, or on the edge of a character where the
// line is longer than the page.
func TestOutputIsCutWhereTextReadsWhole(t *testing.T) {
	a := startAgent(t, nil)
	conn, closeConn := dial(t, a, ssh.PublicKeys(enroll(t, a, "laptop")), "alice")
	defer closeConn()
	task, text := cjkTask(t, a, conn, 40)
	id := string(task.Info().ID)

	for _, tc := range []struct {
		name       string
		max        int
		wholeLines bool // a page of this size ends after a line
	}{
		{"a page of three lines", 100, true},
		{"two bytes, less than a character", 2, false},
		{"seven bytes", 7, false},
	} {
		var all []byte
		for off, pages := int64(0), 0; ; {
			page := rpc[protocol.TaskOutputRequest, protocol.TaskOutputResult](t, conn, protocol.MethodTaskOutput,
				protocol.TaskOutputRequest{ID: id, Stream: protocol.StreamStdout, Offset: off, MaxBytes: tc.max})
			// A page shorter than a character is that character, whole:
			// up to three bytes more than asked for.
			if page.Start != off || len(page.Data) > tc.max+3 || (len(page.Data) == 0 && !page.EOF) {
				t.Fatalf("%s: page at %d = start %d, %d bytes, eof %v", tc.name, off, page.Start, len(page.Data), page.EOF)
			}
			// Every page begins and ends on a character, and so reads
			// whole whatever its size.
			if !utf8.Valid(page.Data) {
				t.Errorf("%s: page at %d has half a character at an edge: %x", tc.name, off, page.Data)
			}
			if tc.wholeLines && !page.EOF && !bytes.HasSuffix(page.Data, []byte("\n")) {
				t.Errorf("%s: page at %d ends inside a line: %q", tc.name, off, lastOf(page.Data))
			}
			all, pages = append(all, page.Data...), pages+1
			off = page.Next
			if page.EOF {
				break
			}
			if pages > 1000 {
				t.Fatalf("%s: the pages do not end", tc.name)
			}
		}
		if string(all) != text {
			t.Errorf("%s: read back %d bytes, want the %d written", tc.name, len(all), len(text))
		}
	}

	// The same output inline, cut to a limit. The head is whole lines of
	// the beginning and the tail whole lines of the end, as many as fit
	// once the head has its line; where there is not room for a line, the
	// edge of a character, never half of one. The output is 40 lines of 31
	// bytes, so what is kept is known for each limit.
	for _, tc := range []struct {
		limit    int64
		head     int  // bytes of the beginning
		tail     int  // bytes of the end
		notLines bool // what is kept is less than lines: the edge of a character
	}{
		{100, 31, 62, false}, // the first line, and the last two
		{62, 31, 31, false},  // the first line, and the last one
		{40, 18, 0, true},    // six characters of the first line: the rest does not fit
		{7, 3, 0, true},      // one character
	} {
		out := a.inline(task, false, tc.limit)
		data := out.Stdout.Data
		want := text[:tc.head] + text[len(text)-tc.tail:]
		if string(data) != want || !out.Stdout.Truncated || out.Stdout.Total != int64(len(text)) {
			t.Errorf("inline with a limit of %d kept %d bytes, want the first %d and the last %d of %d (truncated %v, total %d): %q",
				tc.limit, len(data), tc.head, tc.tail, len(text), out.Stdout.Truncated, out.Stdout.Total, data)
			continue
		}
		if !utf8.Valid(data) {
			t.Errorf("inline with a limit of %d keeps half a character: %x", tc.limit, data)
		}
		if !tc.notLines && (data[tc.head-1] != '\n' || tc.tail > 0 && text[len(text)-tc.tail-1] != '\n') {
			t.Errorf("inline with a limit of %d does not cut after a line and before one", tc.limit)
		}
	}
}

// TestCharacterBeingWrittenIsKeptBack: a program has written the first
// byte of a character and the rest is still to come. Sent as they were,
// the byte would be read as text now and the rest after, and the character
// would come out wrong both times. It is kept back until it is whole.
func TestCharacterBeingWrittenIsKeptBack(t *testing.T) {
	a := startAgent(t, nil)
	conn, closeConn := dial(t, a, ssh.PublicKeys(enroll(t, a, "laptop")), "alice")
	defer closeConn()
	script := cmd(
		`$o = [Console]::OpenStandardOutput(); $o.WriteByte(0x61); $o.WriteByte(0x62); $o.WriteByte(0xE4); $o.Flush(); Start-Sleep -Milliseconds 1500; $o.WriteByte(0xB8); $o.WriteByte(0xAD); $o.Flush()`,
		`printf 'ab\344'; sleep 1.5; printf '\270\255'`)
	started := rpc[protocol.TaskStartRequest, protocol.TaskStartResult](t, conn, protocol.MethodTaskStart,
		protocol.TaskStartRequest{Command: script, WaitS: 0})
	id := started.Task.ID

	var off int64
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		page := rpc[protocol.TaskOutputRequest, protocol.TaskOutputResult](t, conn, protocol.MethodTaskOutput,
			protocol.TaskOutputRequest{ID: id, Stream: protocol.StreamStdout, Offset: off, WaitS: 0.2})
		if n := danglingUTF8(page.Data); n != 0 {
			t.Fatalf("a page ends with %d byte(s) of a character still being written: %x", n, page.Data)
		}
		off = page.Next
		if page.EOF {
			break
		}
	}
	if off == 0 {
		t.Fatal("the task wrote nothing that could be read in 20 seconds")
	}
	// Read as a whole from the start: the character is whole.
	all := rpc[protocol.TaskOutputRequest, protocol.TaskOutputResult](t, conn, protocol.MethodTaskOutput,
		protocol.TaskOutputRequest{ID: id, Stream: protocol.StreamStdout, Offset: 0})
	if string(all.Data) != "ab中" || !all.EOF {
		t.Errorf("the whole stream reads %q, eof %v; want %q", all.Data, all.EOF, "ab中")
	}
}

// lastOf is the end of b as text, for a message.
func lastOf(b []byte) string {
	if len(b) > 40 {
		b = b[len(b)-40:]
	}
	return string(b)
}
