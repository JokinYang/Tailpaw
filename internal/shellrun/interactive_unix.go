//go:build !windows

package shellrun

import (
	"fmt"
	"os"

	"tailpaw/internal/winproc"
)

// interactive is Interactive elsewhere: it starts sh as a login shell,
// which reads the profile and then waits for input. The other invocations
// here only ever start a shell to run a script in it.
func interactive(sh Shell, env []string) (winproc.Options, error) {
	if sh != Sh && sh != "" {
		return winproc.Options{}, fmt.Errorf("shellrun: unsupported shell %q on this platform", sh)
	}
	opts := winproc.Options{Args: []string{loginShell(), "-l"}, Env: append(os.Environ(), env...)}
	if !hasLocale(opts.Env) {
		opts.Env = append(opts.Env, "LANG=C.UTF-8")
	}
	// What is typed there is typed by whoever drives the terminal, often a
	// program, and has no place in the history of the user's own terminals.
	// The shell keeps its history where HISTFILE says, and a profile that
	// names a file has the last word; this is what can be said for it here.
	if !hasVar(opts.Env, "HISTFILE") {
		opts.Env = append(opts.Env, "HISTFILE="+os.DevNull)
	}
	return opts, nil
}

// hasVar says whether env names the variable, to whatever value.
func hasVar(env []string, name string) bool {
	for _, kv := range env {
		if cutKey(kv) == name {
			return true
		}
	}
	return false
}
