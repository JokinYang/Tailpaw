package agentinstall

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

// Runner runs a system command and returns what it printed, stdout and
// stderr together. An error means the command could not run or exited
// non-zero; its output is still returned.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
}

// ExecRunner runs commands for real. On Windows it gives them no console,
// so nothing flashes on the desktop when the caller has none.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	path, err := resolveCommand(name)
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.SysProcAttr = hiddenSysProcAttr()
	out, err := cmd.CombinedOutput()
	// These are short-lived system tools that leave nothing behind, so
	// waiting for the pipes to close is safe here, unlike for the commands
	// a task runs (see internal/winproc).
	text := decodeOutput(out)
	if err != nil {
		return text, fmt.Errorf("%s: %w", name, err)
	}
	return text, nil
}

// resolveCommand finds the program behind name. The system tools live in
// System32 even when PATH lost it, which happens to processes started
// with a stripped environment.
func resolveCommand(name string) (string, error) {
	path, err := exec.LookPath(name)
	if err == nil {
		return path, nil
	}
	if root := os.Getenv("SystemRoot"); root != "" && !strings.ContainsAny(name, `/\.`) {
		for _, cand := range []string{filepath.Join(root, "System32", name), filepath.Join(root, "System32", name+".exe")} {
			if _, statErr := os.Stat(cand); statErr == nil {
				return cand, nil
			}
		}
	}
	return "", err
}

// CommandLine renders a command the way a person would read it: an
// argument with spaces gets quotes. One that carries quotes of its own,
// such as program="C:\Program Files\…", is already one argument to the
// program's own parser and is shown untouched.
func CommandLine(name string, args ...string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, name)
	for _, a := range args {
		parts = append(parts, displayArg(a))
	}
	return strings.Join(parts, " ")
}

func displayArg(a string) string {
	if a == "" {
		return `""`
	}
	if strings.ContainsAny(a, " \t\r\n") && !strings.Contains(a, `"`) {
		return `"` + a + `"`
	}
	return a
}

// isNotFound reports whether a command's error says there is no such
// program, which is how "the tool is not installed" shows up.
func isNotFound(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "executable file not found") || strings.Contains(msg, "command not found")
}

// firstLine keeps a message to its first line, for errors, and drops the
// terminal color sequences some tools emit whether or not anything can
// show them.
func firstLine(s string) string {
	s = strings.TrimFunc(stripANSI(s), unicode.IsSpace)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = strings.TrimRight(s[:i], " \t")
	}
	return s
}

// ansiEscape is a CSI escape sequence, such as the red that systemd's
// tools put around an error.
var ansiEscape = regexp.MustCompile("\x1b\\[[0-9;?]*[A-Za-z]")

func stripANSI(s string) string { return ansiEscape.ReplaceAllString(s, "") }
