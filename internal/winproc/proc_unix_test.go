//go:build !windows

package winproc

import (
	"strconv"
	"syscall"
	"testing"
	"time"
)

// alive reports whether a process or group with the given ID exists. For a
// group, pass the negative ID.
func alive(id int) bool {
	err := syscall.Kill(id, 0)
	return err == nil || err == syscall.EPERM
}

// spawner runs sleep in the background for five minutes and prints its PID
// first. With hold it then sleeps itself; without hold it exits at once.
func spawner(hold bool) []string {
	script := `sleep 300 & echo $!; `
	if hold {
		script += `sleep 300`
	}
	return []string{"sh", "-c", script}
}

func groupGone(p *Process, pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for alive(-p.Pid()) || alive(pid) {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
	return true
}

// TestKillEndsTree checks that Kill reaches a grandchild the command started
// behind its own back: the whole process group is gone.
func TestKillEndsTree(t *testing.T) {
	p, err := Start(Options{Args: spawner(true)})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Close()
	pid, err := strconv.Atoi(firstLine(t, p))
	if err != nil {
		t.Fatalf("child did not print a PID: %v", err)
	}
	if !alive(pid) {
		t.Fatalf("grandchild %d is not running", pid)
	}
	if err := p.Kill(); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	if err := p.Kill(); err != nil {
		t.Errorf("second Kill: %v, want it to be harmless", err)
	}
	if code, err := p.Wait(); err != nil {
		t.Fatalf("Wait: %v", err)
	} else if code == 0 {
		t.Errorf("a killed process exited 0")
	}
	if !groupGone(p, pid, 5*time.Second) {
		t.Errorf("process group %d or grandchild %d survived Kill", p.Pid(), pid)
	}
}

// TestLeftoverEndsOnClose checks the other half of the guarantee: a process
// the command started and then exited from is ended by Close.
func TestLeftoverEndsOnClose(t *testing.T) {
	p, err := Start(Options{Args: spawner(false)})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	pid, err := strconv.Atoi(firstLine(t, p))
	if err != nil {
		t.Fatalf("child did not print a PID: %v", err)
	}
	// Deliberately not drained first: the leftover still holds the write
	// end of the pipe, so EOF only comes once it is gone. A reader must
	// therefore stop at the main process's exit, not at EOF.
	if code, err := p.Wait(); err != nil || code != 0 {
		t.Fatalf("Wait = %d, %v; want 0, nil", code, err)
	}
	if !alive(pid) {
		t.Fatalf("grandchild %d ended on its own, before Close", pid)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Errorf("second Close: %v, want it to be harmless", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for alive(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("grandchild %d survived Close", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
