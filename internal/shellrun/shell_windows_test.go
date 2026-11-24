//go:build windows

package shellrun

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"testing"
)

// run starts spec, collects both streams while it runs, and returns its
// exit code, in the order winproc.Process documents.
func run(t *testing.T, spec Spec) (stdout, stderr []byte, code int) {
	t.Helper()
	p, err := Start(spec)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	var wg sync.WaitGroup
	var out, errOut []byte
	wg.Add(2)
	go func() { defer wg.Done(); out, _ = io.ReadAll(p.Stdout()) }()
	go func() { defer wg.Done(); errOut, _ = io.ReadAll(p.Stderr()) }()
	if spec.Stdin && len(spec.Script) > 0 && strings.Contains(spec.Script, "STDIN_MARKER") {
		io.WriteString(p.Stdin(), "alpha\nbeta\n") //nolint:errcheck
		p.Stdin().Close()
	}
	code, _ = p.Wait()
	p.Kill() //nolint:errcheck // ends whatever holds the streams open; none is fine
	wg.Wait()
	p.Close()
	return out, errOut, code
}

func norm(b []byte) string { return strings.ReplaceAll(strings.TrimSpace(string(b)), "\r\n", "\n") }

func TestPowerShellExitCodeFollowsLastStatement(t *testing.T) {
	for _, tc := range []struct {
		name   string
		script string
		want   int
	}{
		{"explicit exit", "exit 7", 7},
		{"successful cmdlet", "Write-Output ok", 0},
		{"native program's code", "cmd.exe /c exit 3", 3},
		// "> $null" with no backtick: a backtick would escape the dollar
		// sign and make PowerShell write a file named "$null".
		{"failing native program", "cmd.exe /c exit 5 > $null", 5},
		{"failing cmdlet", "Get-Item (Join-Path $env:TEMP 'tailpaw-no-such-file')", 1},
		{"failure earlier, success last", "cmd.exe /c exit 9 2>$null; Write-Output fine", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, code := run(t, Spec{Shell: PowerShell, Script: tc.script})
			if code != tc.want {
				t.Errorf("exit code = %d, want %d", code, tc.want)
			}
		})
	}
}

func TestPowerShellStreams(t *testing.T) {
	out, errOut, code := run(t, Spec{Shell: PowerShell, Script: "Write-Output out-line; [Console]::Error.WriteLine('err-line')"})
	if code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	if norm(out) != "out-line" {
		t.Errorf("stdout = %q", out)
	}
	// -OutputFormat Text keeps PowerShell 5.1 from wrapping redirected
	// stderr in CLIXML when it is started without a console.
	if norm(errOut) != "err-line" {
		t.Errorf("stderr = %q, want exactly err-line", errOut)
	}
}

func TestPowerShellNativeStderrIsNotWrapped(t *testing.T) {
	// The redirection is quoted so that cmd.exe, not PowerShell, sees it:
	// unquoted, PowerShell would treat 1>&2 as its own stream redirection.
	_, errOut, code := run(t, Spec{Shell: PowerShell, Script: `cmd.exe /c 'echo native-err 1>&2'`})
	if code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	if !bytes.Contains(errOut, []byte("native-err")) || bytes.Contains(errOut, []byte("CLIXML")) {
		t.Errorf("stderr = %q, want the native program's text and no CLIXML", errOut)
	}
}

func TestPowerShellStdinAndEnv(t *testing.T) {
	dir := t.TempDir()
	out, _, code := run(t, Spec{
		Shell:  PowerShell,
		Script: "Write-Output ('lines=' + @($input).Count + ' env=' + $env:TAILPAW_TEST_VALUE + ' pwd=' + (Split-Path -Leaf (Get-Location).Path)) # STDIN_MARKER",
		Stdin:  true,
		Env:    []string{"TAILPAW_TEST_VALUE=first", "TAILPAW_TEST_VALUE=second"},
		Dir:    dir,
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if got, want := norm(out), "lines=2 env=second pwd="+lastPathElement(dir); got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
}

// TestPowerShellLongScript checks that a script far past what a command
// line could carry as an argument still runs: it travels encoded.
func TestPowerShellLongScript(t *testing.T) {
	script := "$s = '" + strings.Repeat("x", 12000) + "'\nWrite-Output $s.Length"
	out, _, code := run(t, Spec{Shell: PowerShell, Script: script})
	if code != 0 || norm(out) != "12000" {
		t.Errorf("code = %d, stdout = %q; want 0 and 12000", code, out)
	}
}

// TestPowerShellUTF8AndSystemEncodings: with UTF8 the stream is valid
// UTF-8; by default it is whatever the system code page says, which is
// only checked when that page is not already UTF-8.
func TestPowerShellUTF8AndSystemEncodings(t *testing.T) {
	const script = "Write-Output ([string][char]0x4E2D + [char]0x6587)"
	sys, _, code := run(t, Spec{Shell: PowerShell, Script: script})
	if code != 0 {
		t.Fatalf("exit code = %d", code)
	}
	utf, _, _ := run(t, Spec{Shell: PowerShell, Script: script, UTF8: true})
	if !bytes.Contains(utf, []byte("中文")) {
		t.Errorf("UTF8: stdout = %q, want it to contain 中文", utf)
	}
	t.Logf("system code page output: %x; UTF-8 output: %x", bytes.TrimSpace(sys), bytes.TrimSpace(utf))
	if bytes.Equal(bytes.TrimSpace(sys), []byte("中文")) {
		t.Logf("the system code page is already UTF-8, so the default is too")
	}
}

func TestCMDStreamsAndExitCode(t *testing.T) {
	out, errOut, code := run(t, Spec{Shell: CMD, Script: `echo out-line& echo err-line 1>&2& exit 3`})
	if code != 3 {
		t.Errorf("exit code = %d, want 3", code)
	}
	if norm(out) != "out-line" || norm(errOut) != "err-line" {
		t.Errorf("stdout = %q, stderr = %q", out, errOut)
	}
}

// TestCMDKeepsInnerQuotes: cmd.exe must see the script exactly as given.
func TestCMDKeepsInnerQuotes(t *testing.T) {
	out, _, code := run(t, Spec{Shell: CMD, Script: `echo "a  b"& exit 0`})
	if code != 0 || norm(out) != `"a  b"` {
		t.Errorf("code = %d, stdout = %q; want 0 and \"a  b\"", code, out)
	}
}

func TestCMDEnvAndDir(t *testing.T) {
	dir := t.TempDir()
	out, _, code := run(t, Spec{
		Shell:  CMD,
		Script: `echo %TAILPAW_TEST_VALUE%_%CD%`,
		Env:    []string{"TAILPAW_TEST_VALUE=first", "TAILPAW_TEST_VALUE=second"},
		Dir:    dir,
	})
	if code != 0 {
		t.Fatalf("exit code = %d", code)
	}
	if got, want := norm(out), "second_"+dir; !strings.EqualFold(got, want) {
		t.Errorf("stdout = %q, want %q", got, want)
	}
}

func TestRejectsBadEnvAndUnknownShell(t *testing.T) {
	if _, err := Start(Spec{Script: "echo x", Env: []string{"=C:=C:\\"}}); err == nil {
		t.Error("an environment entry with a bogus key was accepted")
	}
	if _, err := Start(Spec{Script: "echo x", Shell: "csh"}); err == nil {
		t.Error("an unknown shell was accepted")
	}
	if _, err := Start(Spec{Script: "echo x", Env: []string{"TAILPAW_OK=1"}}); err != nil {
		t.Errorf("a valid environment entry was rejected: %v", err)
	}
}

func TestAvailableListsDefaultFirst(t *testing.T) {
	shells := Available()
	if len(shells) == 0 || shells[0].Shell != Default() {
		t.Errorf("Available() = %+v, want the default %q first", shells, Default())
	}
}

func lastPathElement(path string) string {
	parts := strings.Split(strings.TrimRight(path, `\/`), `\`)
	return parts[len(parts)-1]
}
