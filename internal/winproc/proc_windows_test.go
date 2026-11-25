//go:build windows

package winproc

import (
	"bytes"
	"io"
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
//
// The output is read in the background for the whole test: its pipe takes
// no deadlines, and its end comes with EndOutput.
func TestConPTY(t *testing.T) {
	p, err := Start(Options{
		Args:    []string{"cmd.exe", "/d", "/q", "/c", "echo tailpaw-pty-ok& exit 7"},
		Console: &ConsoleOptions{Cols: 120, Rows: 30},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Close()
	if p.Stdout() != nil || p.ConsoleOut() == nil || p.ConsoleIn() == nil {
		t.Fatalf("a console child must have console streams, not pipes")
	}
	if !p.WholeTree() {
		t.Errorf("a console child is not in the job")
	}
	type read struct {
		data []byte
		err  error
	}
	readDone := make(chan read, 1)
	go func() {
		data, err := io.ReadAll(p.ConsoleOut())
		readDone <- read{data, err}
	}()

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
	// The order for a child on a terminal: Wait, Kill, EndOutput, then the
	// output is read to its end.
	p.Kill() //nolint:errcheck // nothing is left
	p.EndOutput()
	select {
	case r := <-readDone:
		if r.err != nil {
			t.Fatalf("reading the console output: %v", r.err)
		}
		// The last line is the console host's to write, after the program
		// has exited: it is there, and it is whole.
		if !bytes.Contains(r.data, []byte("tailpaw-pty-ok\r\n")) {
			t.Errorf("the console output lost its last line: %q", r.data)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the console output did not end after EndOutput")
	}
}

// TestConPTYCtrlCReachesProgram is Ctrl-C on a terminal: the byte written to
// the console's input is what a key press is, and the program on the
// console is interrupted by it.
//
// This used not to work. A child was started in a process group of its own,
// for the sake of pipe children, and a new group is switched off to Ctrl-C
// by the system; the interrupt never arrived. A child on a terminal is not
// started that way any more.
func TestConPTYCtrlCReachesProgram(t *testing.T) {
	p, err := Start(Options{
		CommandLine: `cmd.exe /d /c "ping -n 120 127.0.0.1 >nul"`,
		Console:     &ConsoleOptions{Cols: 80, Rows: 24},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Close()
	go io.Copy(io.Discard, p.ConsoleOut()) //nolint:errcheck // the output is not what is looked at
	exited := make(chan int, 1)
	go func() {
		code, _ := p.Wait()
		exited <- code
	}()
	// Long enough for the program to be the one on the console, rather
	// than the shell that is about to start it.
	select {
	case code := <-exited:
		t.Fatalf("the command exited with %d before any interrupt", code)
	case <-time.After(1500 * time.Millisecond):
	}
	started := time.Now()
	if _, err := p.ConsoleIn().Write([]byte("\x03")); err != nil {
		t.Fatalf("writing Ctrl-C: %v", err)
	}
	select {
	case code := <-exited:
		t.Logf("the program ended %v after Ctrl-C, with status %d", time.Since(started).Round(time.Millisecond), code)
	case <-time.After(10 * time.Second):
		p.Kill() //nolint:errcheck // let the test end
		t.Fatal("Ctrl-C did not reach the program")
	}
	p.EndOutput()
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
