package agent

import "runtime"

// cmdShell names cmd.exe as a task's shell on Windows, where the tests are
// written in its syntax, and leaves the default alone elsewhere.
func cmdShell() string {
	if runtime.GOOS == "windows" {
		return "cmd"
	}
	return ""
}
