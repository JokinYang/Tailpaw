//go:build windows

package shellrun

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"tailpaw/internal/winproc"
)

// run starts spec, collects both streams while it runs, and returns its
// exit code, in the order winproc.Process documents. Its stdin gets "alpha"
// and "beta" when the script says STDIN_MARKER.
func run(t *testing.T, spec Spec) (stdout, stderr []byte, code int) {
	t.Helper()
	input := []byte("alpha\nbeta\n")
	if spec.Stdin && len(spec.Script) > 0 && strings.Contains(spec.Script, "STDIN_MARKER") {
		return runFeeding(t, spec, input)
	}
	return runFeeding(t, spec, nil)
}

// runFeeding is run with input for the command's stdin, which it then
// closes; nil gives it nothing.
func runFeeding(t *testing.T, spec Spec, input []byte) (stdout, stderr []byte, code int) {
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
	if input != nil {
		p.Stdin().Write(input) //nolint:errcheck // asserted by what comes back
		p.Stdin().Close()      //nolint:errcheck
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

// codePointsOfStdin is a command that says, for each line of its stdin, the
// code points of the characters it read. Whether it decoded the bytes right
// is then a fact and not a matter of how they look: 中文 is 20013,25991.
const codePointsOfStdin = "$input | ForEach-Object { [int[]][char[]]$_ -join ',' }"

// utf8InputWays are the two ways a command that is to read UTF-8 is
// started, each with what makes a command take it.
var utf8InputWays = []struct {
	name    string
	carried bool
	wrap    func(script string) string
}{
	{"on cmd's command line", false, func(s string) string { return s }},
	{"past cmd's limit, in a variable", true, func(s string) string { return "$null = '" + strings.Repeat("x", 8000) + "'\n" + s }},
}

// TestUTF8InputWays checks that a command takes the way it is meant to: on
// cmd's command line while it fits, past that in scriptEnv; that both have
// cmd set the code page before PowerShell starts; and that a command that
// is not to read its stdin is started as it always was.
func TestUTF8InputWays(t *testing.T) {
	carried := func(opts winproc.Options) bool {
		for _, kv := range opts.Env {
			if strings.HasPrefix(kv, scriptEnv+"=") {
				return true
			}
		}
		return false
	}
	for _, way := range utf8InputWays {
		opts, err := Prepare(Spec{Shell: PowerShell, Script: way.wrap("Write-Output ok"), Stdin: true, UTF8: true})
		if err != nil {
			t.Fatalf("%s: %v", way.name, err)
		}
		if carried(opts) != way.carried || opts.Args != nil ||
			!strings.Contains(opts.CommandLine, `chcp.com 65001>NUL & `) || !strings.HasSuffix(opts.CommandLine, `"`) {
			t.Errorf("%s: command line %q, carried %v; want carried %v", way.name, opts.CommandLine, carried(opts), way.carried)
		}
	}
	for _, spec := range []Spec{
		{Shell: PowerShell, Script: "Write-Output ok"},
		{Shell: PowerShell, Script: "Write-Output ok", UTF8: true},
		{Shell: PowerShell, Script: "Write-Output ok", Stdin: true},
	} {
		opts, err := Prepare(spec)
		if err != nil {
			t.Fatalf("%+v: %v", spec, err)
		}
		if opts.CommandLine != "" || carried(opts) || len(opts.Args) == 0 {
			t.Errorf("%+v is not started directly: %+v", spec, opts)
		}
	}
}

// TestPowerShellUTF8Stdin: with UTF8, what a command reads on its stdin is
// UTF-8. PowerShell decodes stdin in the console's input code page, read
// once when it starts, and setting it from inside the command is too late:
// UTF-8 text sent to a Chinese Windows came back as 28051,57695,26499,
// 涓枃琛, in the one mode that exists to have UTF-8 end to end.
func TestPowerShellUTF8Stdin(t *testing.T) {
	for _, way := range utf8InputWays {
		out, _, code := runFeeding(t, Spec{Shell: PowerShell, Script: way.wrap(codePointsOfStdin), Stdin: true, UTF8: true}, []byte("中文\n"))
		if code != 0 || norm(out) != "20013,25991" {
			t.Errorf("%s: code %d, the command read %q; want 0 and 20013,25991", way.name, code, norm(out))
		}
	}
	// By default the same bytes are read in the system code page. That is
	// what "system" means, and it is the reason for UTF8.
	out, _, _ := runFeeding(t, Spec{Shell: PowerShell, Script: codePointsOfStdin, Stdin: true}, []byte("中文\n"))
	if norm(out) == "20013,25991" {
		t.Logf("by default the command read %s: the system code page is already UTF-8", norm(out))
	} else {
		t.Logf("by default the command read %s: the system code page is not UTF-8", norm(out))
	}
}

// TestPowerShellUTF8InputIsTheCommand checks that the command started
// behind cmd, for UTF-8 input, is the command asked for: its exit status,
// its environment, its working directory and its stdin arrive, and the
// variable that may have carried it does not reach it.
func TestPowerShellUTF8InputIsTheCommand(t *testing.T) {
	for _, way := range utf8InputWays {
		for _, tc := range []struct {
			name   string
			script string
			want   int
		}{
			{"exit", "exit 7", 7},
			{"native program's code", "cmd.exe /c exit 3", 3},
			{"failing cmdlet", "Get-Item (Join-Path $env:TEMP 'tailpaw-no-such-file')", 1},
			{"success", "Write-Output ok", 0},
		} {
			if _, _, code := runFeeding(t, Spec{Shell: PowerShell, Script: way.wrap(tc.script), Stdin: true, UTF8: true}, []byte{}); code != tc.want {
				t.Errorf("%s, %s: exit code = %d, want %d", way.name, tc.name, code, tc.want)
			}
		}
		dir := t.TempDir()
		out, _, code := runFeeding(t, Spec{
			Shell: PowerShell, Stdin: true, UTF8: true, Dir: dir,
			Env: []string{"TAILPAW_TEST_VALUE=kept"},
			Script: way.wrap("Write-Output ('env=' + $env:TAILPAW_TEST_VALUE + ' pwd=' + (Split-Path -Leaf (Get-Location).Path) +" +
				" ' carried=' + [bool]$env:" + scriptEnv + " + ' lines=' + @($input).Count)"),
		}, []byte("one\ntwo\n"))
		if want := "env=kept pwd=" + lastPathElement(dir) + " carried=False lines=2"; code != 0 || norm(out) != want {
			t.Errorf("%s: code %d, stdout %q; want 0 and %q", way.name, code, norm(out), want)
		}
	}
	// A command that cannot be carried at all is refused, and says so,
	// before anything is started.
	_, err := Start(Spec{Shell: PowerShell, Script: "Write-Output '" + strings.Repeat("x", 20000) + "'", Stdin: true, UTF8: true})
	if err == nil || !strings.Contains(err.Error(), "shorten") {
		t.Errorf("a command that cannot be carried = %v, want an error that says to shorten it", err)
	}
}

// TestPowerShellCarriedCommandSeesNothingOfTheBootstrap: a command carried
// past cmd's limit runs behind a bootstrap, and it is to see no more of
// that than a command on the command line does. What the bootstrap works
// with used to be left in the command's scope: $s held the whole command.
func TestPowerShellCarriedCommandSeesNothingOfTheBootstrap(t *testing.T) {
	probes := []struct {
		name, script, out string
		code              int
		// unset is the variable, if any, that strict mode finds the
		// command has not got.
		unset string
	}{
		{"a variable the command never set", "Write-Output ('s: ' + $(if (Get-Variable s -ErrorAction SilentlyContinue) { 'set' } else { 'unset' }))", "s: unset", 0, ""},
		{"strict mode on it", "Set-StrictMode -Version Latest; Write-Output 'ok'; Write-Output ([bool]$s)", "ok", 1, "s"},
		{"strict mode on the input", "Set-StrictMode -Version Latest; Write-Output 'ok'; Write-Output ([bool]$__in)", "ok", 1, "__in"},
		{"strict mode on the parameter", "Set-StrictMode -Version Latest; Write-Output 'ok'; Write-Output ([bool]$__tailpawIn)", "ok", 1, "__tailpawIn"},
		{"iteration over it", "foreach ($x in $s) { 'one' }; 'done'", "done", 0, ""},
	}
	for _, way := range utf8InputWays {
		for _, probe := range probes {
			out, errOut, code := runFeeding(t, Spec{Shell: PowerShell, Script: way.wrap(probe.script), Stdin: true, UTF8: true}, []byte("line\n"))
			if code != probe.code || norm(out) != probe.out || strings.Join(unsetVariables(string(errOut)), ",") != probe.unset {
				t.Errorf("%s, %s: code %d, stdout %q, variables found unset %q; want %d, %q and %q",
					way.name, probe.name, code, norm(out), unsetVariables(string(errOut)), probe.code, probe.out, probe.unset)
			}
		}
		// The input itself is the command's, all the same.
		out, _, code := runFeeding(t, Spec{Shell: PowerShell, Script: way.wrap("Set-StrictMode -Version Latest; Write-Output @($input).Count"), Stdin: true, UTF8: true}, []byte("line\n"))
		if got := fmt.Sprintf("code %d, stdout %q", code, norm(out)); got != `code 0, stdout "1"` {
			t.Errorf("%s: the input the command sees: %s", way.name, got)
		}
	}
}

// unsetVariables names the variables that PowerShell's error output reports
// as never set, other than the ones what wraps the command consults once
// the command has failed.
func unsetVariables(stderr string) []string {
	var names []string
	for _, m := range variableUnset.FindAllStringSubmatch(escapeFree.ReplaceAllString(stderr, ""), -1) {
		if m[1] != "LASTEXITCODE" {
			names = append(names, m[1])
		}
	}
	return names
}

var (
	escapeFree    = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]")
	variableUnset = regexp.MustCompile(`The variable '\$([A-Za-z_][A-Za-z0-9_]*)' cannot be retrieved because it has not been set`)
)

// endsWhileInputIsOpen starts spec and reports whether it ended within
// wait without its stdin ever being closed, with its exit code and output.
func endsWhileInputIsOpen(t *testing.T, spec Spec, wait time.Duration) (ended bool, code int, out string) {
	t.Helper()
	p, err := Start(spec)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Close() //nolint:errcheck // a process that ended; one that did not is ended here
	type result struct {
		code int
		out  string
	}
	done := make(chan result, 1)
	go func() {
		all, _ := io.ReadAll(p.Stdout())
		code, _ := p.Wait()
		done <- result{code, string(all)}
	}()
	select {
	case r := <-done:
		return true, r.code, r.out
	case <-time.After(wait):
		p.Stdin().Close() //nolint:errcheck // what a caller would do with `tailpaw write --close`
		r := <-done
		return false, r.code, r.out
	}
}

// TestPowerShellUTF8InputLeftAlone is about a command that never reads its
// stdin. It ends at once while its input is open, as it does when it is
// started without all this, as long as the command fits on cmd's command
// line. Past that the bootstrap has to take hold of the input to hand it
// over, and PowerShell then reads to the end of it before it exits, which
// is the price of that way.
func TestPowerShellUTF8InputLeftAlone(t *testing.T) {
	for _, way := range utf8InputWays {
		ended, code, raw := endsWhileInputIsOpen(t, Spec{Shell: PowerShell, Script: way.wrap("Write-Output ('alone ' + (Test-Path Env:" + scriptEnv + "))"), Stdin: true, UTF8: true}, 4*time.Second)
		out := strings.TrimSpace(raw)
		if code != 0 || out != "alone False" {
			t.Errorf("%s: code %d, stdout %q; want 0 and alone False", way.name, code, out)
		}
		if ended == way.carried {
			t.Errorf("%s: ended while the input is open = %v", way.name, ended)
		}
	}
}

// TestPowerShellStdinIsReadAsItComes: a command that writes before it reads
// its stdin writes while the input is still open, however it is started. For
// the command carried past cmd's limit the bootstrap has to hand the input
// over as it comes; piping it in would read it to the end first.
func TestPowerShellStdinIsReadAsItComes(t *testing.T) {
	const script = "Write-Output before\n$n = @($input).Count\nWrite-Output ('after ' + $n)"
	specs := []Spec{{Shell: PowerShell, Script: script, Stdin: true}}
	for _, way := range utf8InputWays {
		specs = append(specs, Spec{Shell: PowerShell, Script: way.wrap(script), Stdin: true, UTF8: true})
	}
	for _, spec := range specs {
		p, err := Start(spec)
		if err != nil {
			t.Fatalf("%+v: %v", spec, err)
		}
		first := make(chan string, 1)
		go func() {
			line, _ := bufio.NewReader(p.Stdout()).ReadString('\n')
			first <- line
		}()
		var line string
		select {
		case line = <-first:
		case <-time.After(15 * time.Second):
			t.Fatalf("nothing came while the input is open (UTF8 %v)", spec.UTF8)
		}
		if strings.TrimSpace(line) != "before" {
			t.Errorf("with the input still open came %q, want before", line)
		}
		io.WriteString(p.Stdin(), "one\ntwo\n") //nolint:errcheck // read back below
		p.Stdin().Close()                       //nolint:errcheck
		rest, _ := io.ReadAll(p.Stdout())
		code, _ := p.Wait()
		p.Close()
		if code != 0 || strings.TrimSpace(string(rest)) != "after 2" {
			t.Errorf("UTF8 %v: code %d, then %q; want 0 and after 2", spec.UTF8, code, rest)
		}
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
