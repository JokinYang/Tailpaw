package winproc

import (
	"bufio"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// script runs one of two scripts with the platform's default scripting
// shell: cmd.exe on Windows, sh elsewhere.
func script(windows, unix string) []string {
	if runtime.GOOS == "windows" {
		return []string{"cmd.exe", "/d", "/c", windows}
	}
	return []string{"sh", "-c", unix}
}

// stdinCountArgs is a command that prints how many lines it read from
// stdin before EOF.
func stdinCountArgs() []string {
	if runtime.GOOS == "windows" {
		return []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "@($input).Count"}
	}
	return []string{"sh", "-c", `n=0; while IFS= read -r line; do n=$((n+1)); done; echo $n`}
}

// drain reads both output streams concurrently, so a child that fills one
// pipe cannot deadlock against a reader blocked on the other.
func drain(p *Process) (out, errOut []byte, err error) {
	type result struct {
		data []byte
		err  error
	}
	oc := make(chan result, 1)
	ec := make(chan result, 1)
	go func() { d, e := io.ReadAll(p.Stdout()); oc <- result{d, e} }()
	go func() { d, e := io.ReadAll(p.Stderr()); ec <- result{d, e} }()
	ro, re := <-oc, <-ec
	return ro.data, re.data, errors.Join(ro.err, re.err)
}

// firstLine reads the first line of the child's stdout.
func firstLine(t *testing.T, p *Process) string {
	t.Helper()
	line, err := bufio.NewReader(p.Stdout()).ReadString('\n')
	if err != nil {
		t.Fatalf("reading first line: %v", err)
	}
	return strings.TrimSpace(line)
}

func TestStreamsAndExitCode(t *testing.T) {
	p, err := Start(Options{
		Args:     script("echo out-line& echo err-line 1>&2", "echo out-line; echo err-line 1>&2"),
		NoWindow: true,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	out, errOut, err := drain(p)
	if err != nil {
		t.Fatalf("reading output: %v", err)
	}
	code, err := p.Wait()
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	p.Close()
	if !strings.Contains(string(out), "out-line") {
		t.Errorf("stdout = %q, want it to contain out-line", out)
	}
	if !strings.Contains(string(errOut), "err-line") {
		t.Errorf("stderr = %q, want it to contain err-line", errOut)
	}
	if strings.Contains(string(out), "err-line") {
		t.Errorf("stderr leaked into stdout: %q", out)
	}
	if code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
}

func TestNonZeroExitCode(t *testing.T) {
	p, err := Start(Options{Args: script("exit 3", "exit 3"), NoWindow: true})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if _, _, err := drain(p); err != nil {
		t.Fatalf("reading output: %v", err)
	}
	code, err := p.Wait()
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	p.Close()
	if code != 3 {
		t.Errorf("exit code = %d, want 3", code)
	}
}

// TestStdinIsEOFUnlessAsked checks the default: a child that reads stdin
// gets EOF right away instead of waiting forever.
func TestStdinIsEOFUnlessAsked(t *testing.T) {
	p, err := Start(Options{Args: stdinCountArgs(), NoWindow: true})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if got := firstLine(t, p); got != "0" {
		t.Errorf("child read %s lines from a stdin nobody asked for, want 0", got)
	}
	if _, _, err := drain(p); err != nil {
		t.Fatalf("reading output: %v", err)
	}
	if code, err := p.Wait(); err != nil || code != 0 {
		t.Errorf("Wait = %d, %v; want 0, nil", code, err)
	}
	p.Close()
}

func TestStdinPipe(t *testing.T) {
	p, err := Start(Options{Args: stdinCountArgs(), Stdin: true, NoWindow: true})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if _, err := io.WriteString(p.Stdin(), "alpha\nbeta\n"); err != nil {
		t.Fatalf("writing stdin: %v", err)
	}
	p.Stdin().Close()
	if got := firstLine(t, p); got != "2" {
		t.Errorf("child read %s lines, want 2", got)
	}
	if _, _, err := drain(p); err != nil {
		t.Fatalf("reading output: %v", err)
	}
	if code, err := p.Wait(); err != nil || code != 0 {
		t.Errorf("Wait = %d, %v; want 0, nil", code, err)
	}
	p.Close()
}

// TestEnvAndDir checks that the child gets the given environment and
// working directory, and that a repeated key resolves to its last value.
func TestEnvAndDir(t *testing.T) {
	dir := t.TempDir()
	env := append(os.Environ(), "TAILPAW_TEST_VALUE=first", "TAILPAW_TEST_VALUE=second")
	p, err := Start(Options{
		// ";" separates the two values because "|" is a pipe to cmd.exe.
		Args:     script("echo %TAILPAW_TEST_VALUE%;%CD%", `printf '%s;%s\n' "$TAILPAW_TEST_VALUE" "$PWD"`),
		Env:      env,
		Dir:      dir,
		NoWindow: true,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	out, _, err := drain(p)
	if err != nil {
		t.Fatalf("reading output: %v", err)
	}
	if code, err := p.Wait(); err != nil || code != 0 {
		t.Errorf("Wait = %d, %v; want 0, nil", code, err)
	}
	p.Close()
	got := strings.TrimSpace(string(out))
	if !strings.HasPrefix(got, "second;") {
		t.Errorf("output = %q, want it to start with \"second|\" (the last value of a repeated key)", got)
	}
	if !strings.Contains(strings.ToLower(got), strings.ToLower(filepath.Base(dir))) {
		t.Errorf("output = %q, want the working directory %q", got, dir)
	}
}
