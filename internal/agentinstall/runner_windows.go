package agentinstall

import (
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/windows"
	"golang.org/x/text/encoding/simplifiedchinese"
)

// hiddenSysProcAttr starts commands without a console. The CLI is often
// run from a console already, but an install requested over a Tailpaw
// session has none, and then every child would flash a window.
func hiddenSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
}

// decodeOutput turns a native tool's bytes into text: UTF-8 when that is
// what they are, GB18030 otherwise. M0 measured that a Chinese Windows
// writes its system tools' output in the OEM code page, 936, unless
// something forces UTF-8, and the fallback is lossless for valid UTF-8
// never reaching it.
func decodeOutput(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	if s, err := simplifiedchinese.GB18030.NewDecoder().Bytes(b); err == nil {
		return string(s)
	}
	return string(b)
}
