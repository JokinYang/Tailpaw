//go:build windows

package sshserver

import (
	"fmt"
	"os"

	"tailpaw/internal/shellrun"
	"tailpaw/internal/winproc"
)

// interactiveShell returns the options that start the shell waiting for
// input: PowerShell without -Command, cmd.exe without /c. Both are found
// through shellrun, which knows where they are on this machine, and both
// load what a login loads, the profile included, which is the point of an
// interactive shell. Nothing is passed on the command line for the shell to
// interpret, so none of the quoting rules apply.
func interactiveShell(sh shellrun.Shell, env []string) (winproc.Options, error) {
	for _, i := range shellrun.Available() {
		if i.Shell != sh {
			continue
		}
		var args []string
		switch sh {
		case shellrun.PowerShell:
			// -NoLogo only: no -NonInteractive, which would make a
			// prompt fail instead of waiting, and no -NoProfile.
			args = []string{i.Path, "-NoLogo"}
		case shellrun.CMD:
			// No /d: autorun is part of what the user set up, and an
			// interactive shell is where it is meant to run.
			args = []string{i.Path}
		default:
			return winproc.Options{}, fmt.Errorf("sshserver: interactive shell %q is not supported on Windows", sh)
		}
		return winproc.Options{Args: args, Env: append(os.Environ(), env...)}, nil
	}
	return winproc.Options{}, fmt.Errorf("sshserver: no shell %q found", sh)
}
