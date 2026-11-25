package winproc

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	_ "tailpaw/internal/testenv" // the shells tests start leave the user's own alone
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

// TestOutputOutlivesTheProcess checks that what a command wrote last is
// still there once it has exited: a command that prints a lot and exits at
// once leaves the end of it in the pipes, and a reader that has lagged,
// even by one read, is owed every byte of that. The reader here keeps up
// until the last few bytes and then stops, so those are in the pipe when
// the process exits; they are read afterwards, in the order Process
// documents. More could not be left behind unread: a pipe holds only so
// much, and a process that has more to write waits for a reader.
//
// On Unix, os/exec's own pipe methods fail this: Wait closes the parent's
// end as soon as the process exits, and what the reader had not come to yet
// is gone.
func TestOutputOutlivesTheProcess(t *testing.T) {
	const (
		size = 300000
		// behind is what is left in the pipe when the process exits. It
		// has to fit a pipe's buffer, which on Windows is 4 KiB.
		behind = 1024
	)
	args := []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		fmt.Sprintf("[Console]::Out.Write('z' * %d)", size)}
	if runtime.GOOS != "windows" {
		args = []string{"sh", "-c", fmt.Sprintf("head -c %d /dev/zero | tr '\\0' z", size)}
	}
	p, err := Start(Options{Args: args, NoWindow: true})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	stderr := make(chan []byte, 1)
	go func() { d, _ := io.ReadAll(p.Stderr()); stderr <- d }()

	out := p.Stdout()
	buf := make([]byte, 32<<10)
	var read int
	for read < size-behind {
		n, err := out.Read(buf[:min(len(buf), size-behind-read)])
		read += n
		if err != nil {
			t.Fatalf("reading the first %d bytes, at %d: %v", size-behind, read, err)
		}
	}
	if code, err := p.Wait(); err != nil || code != 0 {
		t.Fatalf("Wait = %d, %v; want 0, nil", code, err)
	}
	p.Kill() //nolint:errcheck // nothing is left, which is the good case; a tree that is gone says so
	p.EndOutput()
	rest, err := io.ReadAll(out)
	errOut := <-stderr
	p.Close()
	if err != nil {
		t.Fatalf("reading what the process left in its pipe: %v", err)
	}
	if got := read + len(rest); got != size {
		t.Errorf("got %d bytes of the %d the command wrote: %d before the exit, %d after", got, size, read, len(rest))
	}
	if strings.Trim(string(rest), "z") != "" {
		t.Error("what was read after the exit is not what the command wrote")
	}
	if len(errOut) != 0 {
		t.Errorf("stderr = %q, want nothing", errOut)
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
