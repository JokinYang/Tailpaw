//go:build windows

package tasks

import (
	"strconv"
	"strings"
	"testing"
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

func TestTaskOnATerminal(t *testing.T) {
	r := newRegistry(t, t.TempDir(), testLimits())
	task := start(t, r, Spec{Command: `echo tty-ok& exit 7`, TTY: &TTYOptions{Cols: 100, Rows: 30}})
	if info := task.Info(); !info.TTY {
		t.Errorf("Info does not report the terminal: %+v", info)
	}
	if err := task.Resize(120, 40); err != nil {
		t.Errorf("Resize: %v", err)
	}
	if err := task.Resize(0, 0); err == nil {
		t.Error("resizing to nothing succeeded")
	}
	info := finished(t, task)
	if info.ExitCode == nil || *info.ExitCode != 7 {
		t.Errorf("exit = %+v", info.ExitCode)
	}
	// Everything the terminal showed is one stream; the pipe streams stay empty.
	out := readAll(t, task, TTY)
	if !strings.Contains(string(out), "tty-ok") {
		t.Errorf("terminal output = %q", out)
	}
	if c := task.Read(Stdout, 0, 0); len(c.Data) != 0 || !c.EOF {
		t.Errorf("stdout of a terminal task = %+v", c)
	}
}
