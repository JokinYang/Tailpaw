//go:build windows

package winproc

import (
	"bytes"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// stillActive is the exit code GetExitCodeProcess reports for a running
// process.
const stillActive = 259

// spawner is a PowerShell command that starts ping in the background for
// two minutes and prints its PID first. With hold it then sleeps, so the
// spawner itself stays alive; without hold it exits at once and leaves ping
// running behind it.
func spawner(hold bool) []string {
	script := "$p = Start-Process -FilePath ping.exe -ArgumentList '-n','120','127.0.0.1' -WindowStyle Hidden -PassThru; " +
		"[Console]::Out.WriteLine($p.Id); [Console]::Out.Flush(); "
	if hold {
		script += "Start-Sleep -Seconds 60"
	}
	return []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script}
}

// processAlive reports whether pid names a running process.
func processAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == stillActive
}

// waitGone waits for pid to leave the running state.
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

func grandchildPID(t *testing.T, p *Process) int {
	t.Helper()
	pid, err := strconv.Atoi(firstLine(t, p))
	if err != nil {
		t.Fatalf("child did not print a PID: %v", err)
	}
	if !processAlive(pid) {
		t.Fatalf("grandchild %d is not running", pid)
	}
	return pid
}

// TestKillEndsTree checks that Kill reaches a grandchild the command started
// behind its own back.
func TestKillEndsTree(t *testing.T) {
	p, err := Start(Options{Args: spawner(true), NoWindow: true})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Close()
	if !p.WholeTree() {
		t.Skip("the child could not be put in a job on this system; Kill would only reach it")
	}
	gc := grandchildPID(t, p)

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
	if !waitGone(gc, 5*time.Second) {
		t.Errorf("grandchild %d survived Kill", gc)
	}
}

// TestLeftoverEndsOnClose checks the other half of the guarantee: a process
// the command started and then exited from is ended by Close.
func TestLeftoverEndsOnClose(t *testing.T) {
	p, err := Start(Options{Args: spawner(false), NoWindow: true})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	gc := grandchildPID(t, p)
	if _, _, err := drain(p); err != nil {
		t.Fatalf("reading output: %v", err)
	}
	if code, err := p.Wait(); err != nil || code != 0 {
		t.Fatalf("Wait = %d, %v; want 0, nil", code, err)
	}
	if !p.WholeTree() {
		t.Skip("the child could not be put in a job on this system")
	}
	if !processAlive(gc) {
		t.Fatalf("grandchild %d ended on its own, before Close", gc)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Errorf("second Close: %v, want it to be harmless", err)
	}
	if !waitGone(gc, 5*time.Second) {
		t.Errorf("grandchild %d survived Close", gc)
	}
}

// TestConPTY checks the pseudoconsole path: the same suspended start, job
// assignment and resume, with a console instead of pipes.
func TestConPTY(t *testing.T) {
	p, err := Start(Options{
		Args:    []string{"cmd.exe", "/d", "/q", "/c", "echo tailpaw-pty-ok& exit 7"},
		Console: &ConsoleOptions{Cols: 120, Rows: 30},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Close()
	if p.Stdout() != nil || p.ConsoleOut() == nil {
		t.Fatalf("a console child must have console streams, not pipes")
	}
	if !p.WholeTree() {
		t.Errorf("a console child is not in the job")
	}

	out, ok := p.ConsoleOut().(*os.File)
	if !ok {
		t.Fatalf("ConsoleOut is %T, want *os.File for deadlines", p.ConsoleOut())
	}
	var buf bytes.Buffer
	deadline := time.Now().Add(20 * time.Second)
	for !bytes.Contains(buf.Bytes(), []byte("tailpaw-pty-ok")) {
		if time.Now().After(deadline) {
			t.Fatalf("no marker in the console output; got %q", buf.String())
		}
		out.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck // deadlines on pipes always succeed
		chunk := make([]byte, 4096)
		n, err := out.Read(chunk)
		buf.Write(chunk[:n])
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil {
			t.Fatalf("reading console output: %v", err)
		}
	}
	t.Logf("console output: %q", strings.TrimSpace(buf.String()))

	if err := p.Resize(100, 40); err != nil {
		t.Errorf("Resize: %v", err)
	}
	if err := p.Resize(0, 0); err == nil {
		t.Errorf("Resize to an empty size succeeded, want an error")
	}
	code, err := p.Wait()
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if code != 7 {
		t.Errorf("exit code = %d, want 7", code)
	}
}

// TestNoWindowChildsEnvironment checks that a child started without a
// console still gets a usable environment: Windows children need SystemRoot
// and friends, which a hand-built block could drop.
func TestNoWindowChildsEnvironment(t *testing.T) {
	p, err := Start(Options{
		Args:     []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "[Console]::Out.WriteLine($env:SystemRoot.Length -gt 0); [Console]::Out.WriteLine([Console]::OutputEncoding.CodePage)"},
		NoWindow: true,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	out, _, err := drain(p)
	if err != nil {
		t.Fatalf("reading output: %v", err)
	}
	if code, err := p.Wait(); err != nil || code != 0 {
		t.Fatalf("Wait = %d, %v; want 0, nil", code, err)
	}
	p.Close()
	got := strings.TrimSpace(string(out))
	if !strings.HasPrefix(got, "True") {
		t.Errorf("output = %q, want SystemRoot to be set", got)
	}
	t.Logf("console-less child: SystemRoot set, Console.OutputEncoding code page %s", strings.TrimSpace(strings.TrimPrefix(got, "True")))
}
