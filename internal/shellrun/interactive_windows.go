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
			// -NoLogo only, as to the flags: no -NonInteractive, which would
			// make a prompt fail instead of waiting, and no -NoProfile.
			//
			// The command is not one to run but two settings to make. By
			// default PSReadLine draws its guess at what comes next, the
			// last line of the history, right after the prompt: to whatever
			// reads the terminal, an agent above all, that is as good as
			// typed, and it stays until something else is. And it keeps
			// what is typed in the history of the user's own terminals,
			// where nobody typed it. The profile has been loaded by the
			// time this runs, so these are what is left.
			args = []string{i.Path, "-NoLogo", "-NoExit", "-Command",
				"if (Get-Module PSReadLine) { Set-PSReadLineOption -PredictionSource None -HistorySaveStyle SaveNothing }"}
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
