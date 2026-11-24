//go:build !windows

package sshserver

import (
	"strconv"
	"strings"
	"syscall"
	"time"

	"tailpaw/internal/shellrun"
)

// treeShell runs a command that starts a long-lived process behind its own
// back and prints that process's ID first.
const (
	treeShell  = shellrun.Sh
	treeScript = `sleep 300 & echo $!; sleep 300`
)

func atoiPID(line string) (int, error) { return strconv.Atoi(strings.TrimSpace(line)) }

func processAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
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
