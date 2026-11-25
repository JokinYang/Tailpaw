//go:build windows

package cli

import (
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// startDetached starts `tailpaw agent run` for dataDir with nothing
// attached to this process: no console, no pipes, and it outlives the
// command that started it.
//
// The agent needs a console for the children it runs, and a plain launch
// would put one on the desktop. So it is started the way the autostart
// entry starts it, through a console host that shows nothing. --headless
// is undocumented: M0 measured it working on Windows 11. With plain, the
// agent is started with no console at all, which is what to try where the
// headless host is not available.
func startDetached(exe, dataDir string, plain bool) error {
	if plain {
		cmd := exec.Command(exe, "agent", "run", "--data-dir", dataDir)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP,
		}
		return cmd.Start()
	}
	verb, _ := windows.UTF16PtrFromString("open")
	host, _ := windows.UTF16PtrFromString(`conhost.exe`)
	params, _ := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{"--headless", exe, "agent", "run", "--data-dir", dataDir}))
	return windows.ShellExecute(0, verb, host, params, nil, windows.SW_SHOWNORMAL)
}

// isTerminal reports whether f is a console a person types into.
func isTerminal(f *os.File) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}

// processAlive reports whether p is still running.
func processAlive(p *os.Process) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(p.Pid))
	if err != nil {
		return false // gone, or not this user's to ask about
	}
	defer windows.CloseHandle(h) //nolint:errcheck // only asking
	event, err := windows.WaitForSingleObject(h, 0)
	return err == nil && event == uint32(windows.WAIT_TIMEOUT)
}
