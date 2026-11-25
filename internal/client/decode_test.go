package client_test

import (
	"bytes"
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"

	"tailpaw/internal/client"
)

// TestDecode is about the output of a Chinese Windows: GB18030, with lines
// of plain ASCII in between, decoded a line at a time and named for what it
// is.
func TestDecode(t *testing.T) {
	gb := func(s string) []byte {
		t.Helper()
		b, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte(s))
		if err != nil {
			t.Fatalf("encoding %q in GB18030: %v", s, err)
		}
		return b
	}
	lines := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	for _, tc := range []struct {
		name string
		in   []byte
		text string
		want string
	}{
		{"nothing", nil, "", "utf-8"},
		{"plain ASCII", []byte("ok\r\n"), "ok\r\n", "utf-8"},
		{"UTF-8", []byte("中文\n"), "中文\n", "utf-8"},
		{"GB18030", lines(gb("中文输出"), []byte("\r\n")), "中文输出\r\n", "gb18030"},
		// What `Write-Output "中文"; (Get-Culture).Name` prints on such a
		// Windows. It used to be reported as mixed, for the ASCII line.
		{"GB18030 with ASCII lines between", lines(gb("中文输出：设备端代码页"), []byte("\r\n"), []byte("zh-CN\r\n"), []byte("\r\n"), gb("再一行"), []byte("\r\n")),
			"中文输出：设备端代码页\r\nzh-CN\r\n\r\n再一行\r\n", "gb18030"},
		{"lines in two encodings", lines(gb("中文"), []byte("\r\n"), []byte("中文\n")), "中文\r\n中文\n", "mixed"},
		{"a character cut at the end", append([]byte("a\xe4\xb8"), 0xAD, 0xE4, 0xB8), "a中\xe4\xb8", "utf-8"},
		// Only a beginning in UTF-8 is a character cut at the end. GB18030
		// ends a character with a byte that would begin one in UTF-8, and
		// both of these were read as UTF-8 with a piece missing.
		{"GB18030 ending in a character", gb("done:中"), "done:中", "gb18030"},
		{"a line of GB18030 cut before its end", gb("[info] 已连接\r\n")[:len("[info] ")+2], "[info] 已", "gb18030"},
		{"GB18030, ASCII and one character", append([]byte("count: 3, "), gb("文")...), "count: 3, 文", "gb18030"},
		// Two bytes of a three-byte character at the end of a stream are
		// UTF-8 with a piece missing: there is no such character in GB18030
		// that would end there.
		{"two bytes of a character at the end", []byte("ok\xe4\xb8"), "ok\xe4\xb8", "utf-8"},
	} {
		got := client.Decode(tc.in)
		if got.Text != tc.text || got.Encoding != tc.want {
			t.Errorf("%s: Decode = %q, %q; want %q, %q", tc.name, got.Text, got.Encoding, tc.text, tc.want)
		}
	}
}
