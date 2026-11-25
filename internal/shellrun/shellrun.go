// Package shellrun starts a command line under a shell, the way an SSH
// server or a task runner needs it: one string in, a process with separate
// output streams and a meaningful exit code out.
//
// The shells differ in how they should be invoked and in what their exit
// code means, and both differences are absorbed here. In particular a
// command string must reach cmd.exe unescaped, because cmd.exe parses its
// own command line, and PowerShell has to be told to exit with the status
// of the last statement, because it otherwise exits 0 whatever happened.
package shellrun

import (
	"fmt"
	"os"
	"regexp"

	"tailpaw/internal/winproc"
)

// Shell names the program that interprets a command line.
type Shell string

const (
	// PowerShell is PowerShell 7, or Windows PowerShell 5.1 when 7 is
	// not installed. Windows only.
	PowerShell Shell = "pwsh"
	// CMD is cmd.exe. Windows only.
	CMD Shell = "cmd"
	// Sh is the user's login shell, or /bin/sh. Not Windows.
	Sh Shell = "sh"
)

// Info describes a shell that exists on this machine.
type Info struct {
	Shell  Shell
	Path   string
	Flavor string // "PowerShell 7" or "Windows PowerShell"; empty otherwise
}

// Spec describes a command to run.
type Spec struct {
	// Shell interprets Script. Empty means Default.
	Shell Shell
	// Script is the command line, in the Shell's own syntax.
	Script string
	// Dir is the working directory. Empty means the caller's.
	Dir string
	// Env holds KEY=value lines to set on top of the caller's
	// environment. A key may be given more than once; the last one wins.
	Env []string
	// Stdin asks for a pipe the caller can write to the command's stdin.
	Stdin bool
	// UTF8 asks Windows shells to emit UTF-8 instead of the system code
	// page. System tools then switch to English output (see
	// docs/spikes.md); the default keeps each output stream in one
	// consistent encoding and leaves decoding to the reader.
	UTF8 bool
}

var envKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Default is the shell to use when Spec.Shell is empty.
func Default() Shell { return defaultShell }

// Available lists the shells that exist on this machine, default first.
func Available() []Info { return available() }

// Known reports whether sh is one of the shells Available lists.
func Known(sh Shell) bool {
	for _, i := range available() {
		if i.Shell == sh {
			return true
		}
	}
	return false
}

// Start runs spec and returns the running process. Read its output while it
// runs; see winproc.Process for the order of Wait, Kill and Close.
func Start(spec Spec) (*winproc.Process, error) {
	opts, err := Prepare(spec)
	if err != nil {
		return nil, err
	}
	return winproc.Start(opts)
}

// Interactive returns the options that start a shell waiting for input, as
// a terminal session wants one: the login shell elsewhere, PowerShell or
// cmd.exe on Windows, each loading what a login loads, the profile
// included. The caller puts it on a terminal and sets the terminal's size.
// env holds KEY=value lines to add, as Spec.Env does.
//
// It is for a session that has somewhere to read what a person types: the
// process reads and answers on its streams until it is ended.
func Interactive(sh Shell, env []string) (winproc.Options, error) {
	if sh == "" {
		sh = Default()
	}
	if err := ValidateEnv(env); err != nil {
		return winproc.Options{}, err
	}
	return interactive(sh, env)
}

// Prepare turns spec into the options that start its process, without
// starting it. Start is Prepare followed by winproc.Start. A caller that
// needs to change how the process is attached, to put it on a terminal
// for instance, edits the options in between.
func Prepare(spec Spec) (winproc.Options, error) {
	sh := spec.Shell
	if sh == "" {
		sh = Default()
	}
	if err := ValidateEnv(spec.Env); err != nil {
		return winproc.Options{}, err
	}
	opts := winproc.Options{
		Env:   append(os.Environ(), spec.Env...),
		Dir:   spec.Dir,
		Stdin: spec.Stdin,
	}
	if err := prepare(sh, spec, &opts); err != nil {
		return winproc.Options{}, err
	}
	return opts, nil
}

// ValidateEnv rejects environment lines that could not be passed to a
// process: a key is letters, digits and underscores, and starts with a
// letter or an underscore. That rules out the hidden "=C:=…" entries of
// Windows environment blocks among other oddities.
func ValidateEnv(env []string) error {
	for _, kv := range env {
		key, _, ok := cutEnv(kv)
		if !ok || !envKey.MatchString(key) {
			return fmt.Errorf("shellrun: invalid environment entry %q", kv)
		}
	}
	return nil
}

func cutEnv(kv string) (key, value string, ok bool) {
	for i := 0; i < len(kv); i++ {
		if kv[i] == '=' {
			return kv[:i], kv[i+1:], true
		}
	}
	return "", "", false
}
