//go:build !windows

package cli

import (
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/term"
)

// startDetached starts `tailpaw agent run` for dataDir in a session of
// its own, with nothing attached to the process that started it: it
// outlives that process and its terminal, and it takes no input.
func startDetached(exe, dataDir string, _ bool) error {
	cmd := exec.Command(exe, "agent", "run", "--data-dir", dataDir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	// Nil streams give the child /dev/null: the agent's diagnostics are
	// kept in memory for `tailpaw agent logs`.
	return cmd.Start()
}

// isTerminal reports whether f is a terminal a person types into.
func isTerminal(f *os.File) bool {
	return term.IsTerminal(int(f.Fd()))
}

// processAlive reports whether p is still running.
func processAlive(p *os.Process) bool {
	return p.Signal(syscall.Signal(0)) == nil
}
