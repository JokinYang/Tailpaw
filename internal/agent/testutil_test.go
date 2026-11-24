package agent

import (
	"net"
	"runtime"
)

// sshPort is the port of the agent's direct SSH listener.
func (a *Agent) sshPort() int {
	_, port, _ := net.SplitHostPort(a.Addr().String())
	n, _ := atoi(port)
	return n
}

// cmdShell names cmd.exe as a task's shell on Windows, where the tests are
// written in its syntax, and leaves the default alone elsewhere.
func cmdShell() string {
	if runtime.GOOS == "windows" {
		return "cmd"
	}
	return ""
}
