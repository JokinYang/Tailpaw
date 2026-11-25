//go:build !windows

package sshserver

import (
	"fmt"
	"os"
	"strings"

	"tailpaw/internal/shellrun"
	"tailpaw/internal/winproc"
)

// interactiveShell returns the options that start sh as a login shell, which
// reads the profile and then waits for input. shellrun only ever starts a
// shell to run a script in it, so this invocation is composed here.
func interactiveShell(sh shellrun.Shell, env []string) (winproc.Options, error) {
	if sh != shellrun.Sh {
		return winproc.Options{}, fmt.Errorf("sshserver: interactive shell %q is not supported on this platform", sh)
	}
	for _, i := range shellrun.Available() {
		if i.Shell != sh {
			continue
		}
		opts := winproc.Options{Args: []string{i.Path, "-l"}, Env: append(os.Environ(), env...)}
		// Without a locale, tools fall back to ASCII or to whatever the
		// C locale allows and mangle anything else, as shellrun notes.
		if !hasLocale(opts.Env) {
			opts.Env = append(opts.Env, "LANG=C.UTF-8")
		}
		return opts, nil
	}
	return winproc.Options{}, fmt.Errorf("sshserver: no shell %q found", sh)
}

// hasLocale reports whether env names a locale in any of the variables
// that set one.
func hasLocale(env []string) bool {
	for _, kv := range env {
		if key, _, ok := strings.Cut(kv, "="); ok {
			switch key {
			case "LANG", "LC_ALL", "LC_CTYPE":
				return true
			}
		}
	}
	return false
}
