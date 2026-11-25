//go:build windows

package shellrun

import (
	"fmt"
	"os"

	"tailpaw/internal/winproc"
)

// interactive is Interactive on Windows: it starts the shell waiting for
// input, PowerShell without -Command and cmd.exe without /c.
func interactive(sh Shell, env []string) (winproc.Options, error) {
	for _, i := range available() {
		if i.Shell != sh {
			continue
		}
		var args []string
		switch sh {
		case PowerShell:
			// -NoLogo only: no -NonInteractive, which would make a prompt
			// fail instead of waiting, and no -NoProfile.
			args = []string{i.Path, "-NoLogo"}
		case CMD:
			// No /d: autorun is part of what the user set up, and an
			// interactive shell is where it is meant to run.
			args = []string{i.Path}
		default:
			return winproc.Options{}, fmt.Errorf("shellrun: unsupported shell %q on Windows", sh)
		}
		return winproc.Options{Args: args, Env: append(os.Environ(), env...)}, nil
	}
	return winproc.Options{}, fmt.Errorf("%w: %q", errNoShell, sh)
}
