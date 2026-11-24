//go:build !windows

package shellrun

import (
	"fmt"
	"os"

	"tailpaw/internal/winproc"
)

const defaultShell = Sh

func available() []Info {
	return []Info{{Shell: Sh, Path: loginShell()}}
}

// loginShell returns $SHELL, or /bin/sh when it is not set, as under
// systemd. A non-interactive shell does not read profile files, so the
// environment it gets is the agent's own.
func loginShell() string {
	if e := os.Getenv("SHELL"); e != "" {
		return e
	}
	return "/bin/sh"
}

func prepare(sh Shell, spec Spec, opts *winproc.Options) error {
	if sh != Sh {
		return fmt.Errorf("shellrun: unsupported shell %q", sh)
	}
	opts.Args = []string{loginShell(), "-c", spec.Script}
	// Without a locale, tools fall back to ASCII or to whatever the
	// C locale allows and mangle anything else they are asked to print.
	if !hasLocale(opts.Env) {
		opts.Env = append(opts.Env, "LANG=C.UTF-8")
	}
	return nil
}

func hasLocale(env []string) bool {
	for _, kv := range env {
		switch cutKey(kv) {
		case "LANG", "LC_ALL", "LC_CTYPE":
			return true
		}
	}
	return false
}

func cutKey(kv string) string {
	for i := 0; i < len(kv); i++ {
		if kv[i] == '=' {
			return kv[:i]
		}
	}
	return kv
}
