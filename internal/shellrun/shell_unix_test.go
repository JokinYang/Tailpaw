//go:build !windows

package shellrun

import (
	"io"
	"os"
	"strings"
	"sync"
	"testing"
)

// run starts spec, collects both streams while it runs, and returns its
// exit code, in the order winproc.Process documents. When the script
// mentions STDIN_MARKER, two lines are written to the command's stdin.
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
	if spec.Stdin && strings.Contains(spec.Script, "STDIN_MARKER") {
		io.WriteString(p.Stdin(), "alpha\nbeta\n") //nolint:errcheck
		p.Stdin().Close()
	}
	code, _ = p.Wait()
	p.Kill() //nolint:errcheck // ends whatever holds the streams open; none is fine
	wg.Wait()
	p.Close()
	return out, errOut, code
}

func norm(b []byte) string { return strings.TrimSpace(string(b)) }

func TestShStreamsAndExitCode(t *testing.T) {
	out, errOut, code := run(t, Spec{Script: "echo out-line; echo err-line 1>&2; exit 3"})
	if code != 3 {
		t.Errorf("exit code = %d, want 3", code)
	}
	if norm(out) != "out-line" || norm(errOut) != "err-line" {
		t.Errorf("stdout = %q, stderr = %q", out, errOut)
	}
}

func TestShStdinEnvAndDir(t *testing.T) {
	dir := t.TempDir()
	out, _, code := run(t, Spec{
		Script: `n=0; while IFS= read -r line; do n=$((n+1)); done; printf 'lines=%s env=%s pwd=%s\n' "$n" "$TAILPAW_TEST_VALUE" "$(basename "$PWD")" # STDIN_MARKER`,
		Stdin:  true,
		Env:    []string{"TAILPAW_TEST_VALUE=first", "TAILPAW_TEST_VALUE=second"},
		Dir:    dir,
	})
	if code != 0 {
		t.Fatalf("exit code = %d", code)
	}
	if got, want := norm(out), "lines=2 env=second pwd="+baseName(dir); got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
}

func TestShAddsLocaleWhenMissing(t *testing.T) {
	// The agent's own environment is inherited, so only assert when this
	// process does not already carry a locale.
	if hasLocale(os.Environ()) {
		t.Skip("a locale is already set")
	}
	out, _, _ := run(t, Spec{Script: `printf '%s' "$LANG"`})
	if norm(out) != "C.UTF-8" {
		t.Errorf("LANG = %q, want C.UTF-8", out)
	}
}

func TestRejectsBadEnvAndUnknownShell(t *testing.T) {
	if _, err := Start(Spec{Script: "echo x", Env: []string{"=bogus=1"}}); err == nil {
		t.Error("an environment entry with a bogus key was accepted")
	}
	if _, err := Start(Spec{Script: "echo x", Shell: "csh"}); err == nil {
		t.Error("an unknown shell was accepted")
	}
}

func baseName(path string) string {
	parts := strings.Split(strings.TrimRight(path, "/"), "/")
	return parts[len(parts)-1]
}
