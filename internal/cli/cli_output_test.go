package cli

import (
	"runtime"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestOutputReadsWholeInPages is output that is not ASCII, read a page at
// a time with pages smaller than a line. A page used to be cut wherever
// max_bytes fell, inside a character: the rest of that character came back
// with the next page, and neither page read as UTF-8 from there on, so
// the text was garbled from the cut to the end of the line.
func TestOutputReadsWholeInPages(t *testing.T) {
	device := lanDevice(t)
	h := newHarness(t, device)
	h.pairLAN(device)
	const lines = 12
	text := strings.Repeat(strings.Repeat("中", 20)+"\n", lines)
	// The device prints it as UTF-8, whichever of its shells runs it.
	flags, command := []string{"--encoding", "utf8"}, "printf '"+strings.Repeat(strings.Repeat("中", 20)+"\\n", lines)+"'"
	if runtime.GOOS == "windows" {
		flags, command = []string{"--shell", "pwsh", "--encoding", "utf8"}, "[Console]::Out.Write(('中' * 20 + [char]10) * 12)"
	}
	var task struct {
		Task struct {
			ID string `json:"id"`
		} `json:"task"`
	}
	h.json(append(append([]string{"start"}, flags...), "bench-01", "--", command)...).into(t, &task)

	// Followed to the end, as a person reads it.
	if r := h.run("output", "bench-01", task.Task.ID, "--follow"); r.exit != 0 || r.out != text {
		t.Fatalf("output --follow: exit %d, %d bytes, want the %d printed; stderr %q", r.exit, len(r.out), len(text), r.errOut)
	}

	for _, tc := range []struct {
		name       string
		max        int
		wholeLines bool // pages of this size end after a line
	}{
		{"a page of a line", 64, true},
		{"seven bytes", 7, false},
	} {
		var all strings.Builder
		for off, pages := int64(0), 0; ; {
			var d struct {
				Start, Next int64
				EOF         bool   `json:"eof"`
				Encoding    string `json:"encoding"`
				Text        string `json:"data"`
			}
			h.json("output", "bench-01", task.Task.ID, "--offset", strconv.FormatInt(off, 10), "--max-bytes", strconv.Itoa(tc.max)).into(t, &d)
			if d.Start != off || (d.Text == "" && !d.EOF) {
				t.Fatalf("%s: page at %d = start %d, %d bytes, eof %v", tc.name, off, d.Start, len(d.Text), d.EOF)
			}
			if !utf8.ValidString(d.Text) {
				t.Errorf("%s: page at %d has half a character at an edge: %x", tc.name, off, d.Text)
			}
			if d.Encoding != "utf-8" {
				t.Errorf("%s: page at %d is read as %s, want utf-8", tc.name, off, d.Encoding)
			}
			if tc.wholeLines && !d.EOF && !strings.HasSuffix(d.Text, "\n") {
				t.Errorf("%s: page at %d ends inside a line: %q", tc.name, off, d.Text)
			}
			all.WriteString(d.Text)
			off = d.Next
			pages++
			if d.EOF {
				break
			}
			if pages > 200 {
				t.Fatalf("%s: the pages do not end", tc.name)
			}
		}
		if got := all.String(); got != text {
			t.Errorf("%s: read back %d bytes, want the %d printed", tc.name, len(got), len(text))
		}
	}
}
