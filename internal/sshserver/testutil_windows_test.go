//go:build windows

package sshserver

import (
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"tailpaw/internal/shellrun"
)

// treeShell runs a command that starts a long-lived process behind its own
// back and prints that process's ID first.
const (
	treeShell  = shellrun.PowerShell
	treeScript = "$p = Start-Process -FilePath ping.exe -ArgumentList '-n','120','127.0.0.1' -WindowStyle Hidden -PassThru; " +
		"[Console]::Out.WriteLine($p.Id); [Console]::Out.Flush(); Start-Sleep -Seconds 60"
)

func atoiPID(line string) (int, error) { return strconv.Atoi(strings.TrimSpace(line)) }

const stillActive = 259

func processAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h) //nolint:errcheck
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == stillActive
}

func waitGone(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for processAlive(pid) {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
	return true
}
