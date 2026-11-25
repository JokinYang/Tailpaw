//go:build windows

package winproc

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// aliveBelow lists the processes alive below pid, by parent. It sees
// nothing of a process whose parent has exited, so it is no way to tell
// whether a sweep found everything: what is to be ended is noted by its
// ID first, and looked for by that.
func aliveBelow(pid uint32) []uint32 {
	children, err := childrenTable()
	if err != nil {
		return nil
	}
	var alive []uint32
	var walk func(id uint32)
	walk = func(id uint32) {
		for _, c := range children[id] {
			if !contains(alive, c) {
				alive = append(alive, c)
				walk(c)
			}
		}
	}
	walk(pid)
	return alive
}

func contains(list []uint32, v uint32) bool {
	for _, n := range list {
		if n == v {
			return true
		}
	}
	return false
}

// nameOf is a process's executable name.
func nameOf(pid uint32) string {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return "?"
	}
	defer windows.CloseHandle(snapshot) //nolint:errcheck
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err := windows.Process32First(snapshot, &pe); err == nil; err = windows.Process32Next(snapshot, &pe) {
		if pe.ProcessID == pid {
			return windows.UTF16PtrToString(&pe.ExeFile[0])
		}
	}
	return "gone"
}

// namedBelow lists the processes alive below pid, by parent, named name.
func namedBelow(pid uint32, name string) []uint32 {
	var found []uint32
	for _, c := range aliveBelow(pid) {
		if strings.EqualFold(nameOf(c), name) {
			found = append(found, c)
		}
	}
	return found
}

// waitNamed waits until at least n processes named name are alive below
// pid, and lists them.
func waitNamed(t *testing.T, pid uint32, name string, n int) []uint32 {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		found := namedBelow(pid, name)
		if len(found) >= n {
			return found
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d processes named %s below %d, want %d", len(found), name, pid, n)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitBelow waits until at least n processes are alive below pid, and
// lists them.
func waitBelow(t *testing.T, pid uint32, n int) []uint32 {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		alive := aliveBelow(pid)
		if len(alive) >= n {
			return alive
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d processes below %d, want %d", len(alive), pid, n)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// names lists processes by executable.
func names(pids []uint32) string {
	out := make([]string, len(pids))
	for i, p := range pids {
		out[i] = nameOf(p)
	}
	return strings.Join(out, ", ")
}

// endLeftovers ends whatever of pids is still running: the test's own, in
// case what was to end them did not.
func endLeftovers(pids ...uint32) {
	for _, pid := range pids {
		if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid); err == nil {
			windows.TerminateProcess(h, 1) //nolint:errcheck // the test's own leftover
			windows.CloseHandle(h)         //nolint:errcheck
		}
	}
}

// gone fails the test if any of pids is still running five seconds on.
func gone(t *testing.T, what string, pids ...uint32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var left []uint32
		for _, pid := range pids {
			if processAlive(int(pid)) {
				left = append(left, pid)
			}
		}
		if len(left) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("%s left %s running: %v", what, names(left), left)
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// pyAlias is the Python launcher, an app execution alias, where there is
// one: what it starts is outside the job of whoever started it.
func pyAlias(t *testing.T) string {
	t.Helper()
	py, err := exec.LookPath("py.exe")
	if err != nil {
		t.Skip("no app execution alias to start something through: py.exe was not found")
	}
	return py
}

// TestEndsWhatStartedThroughAnAlias is a command that starts something
// through an app execution alias, which the job does not hold (see
// tree_windows.go). Killing the command has to end it all the same. This
// is the simplest shape of it: the alias's process is the command's own
// child.
func TestEndsWhatStartedThroughAnAlias(t *testing.T) {
	py := pyAlias(t)
	p, err := Start(Options{CommandLine: `C:\Windows\System32\cmd.exe /d /s /c ""` + py + `" -c "import time; time.sleep(600)""`, NoWindow: true})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Close() //nolint:errcheck // whatever is left
	root := uint32(p.Pid())
	started := append(waitNamed(t, root, "py.exe", 1), waitNamed(t, root, "python.exe", 1)...)
	t.Cleanup(func() { endLeftovers(started...) })
	t.Logf("below the command: %s", names(aliveBelow(root)))

	if err := p.Kill(); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	p.Wait()  //nolint:errcheck // ended by the Kill
	p.Close() //nolint:errcheck
	gone(t, "Kill", started...)
}

// TestEndsWhatAnAliasStartedBelowAnotherCommand is the same with another
// command in between: the command, a cmd.exe it runs, the alias's process
// and what it started. Ending the job first took that cmd.exe away, and
// with it the only way to what was below it (measured: missed six times
// in seven).
func TestEndsWhatAnAliasStartedBelowAnotherCommand(t *testing.T) {
	py := pyAlias(t)
	dir := t.TempDir()
	// A batch file is read with the line ends of a Windows text file. The
	// first runs a cmd.exe of its own for the second, which is what puts
	// a command in between.
	outer, inner := filepath.Join(dir, "run.bat"), filepath.Join(dir, "run-alias.bat")
	if err := os.WriteFile(inner, []byte(`@"`+py+`" -c "import time; time.sleep(600)"`+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outer, []byte(`@C:\Windows\System32\cmd.exe /d /c "`+inner+`"`+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Start(Options{CommandLine: `C:\Windows\System32\cmd.exe /d /s /c ""` + outer + `""`, NoWindow: true})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Close() //nolint:errcheck // whatever is left
	root := uint32(p.Pid())
	started := append(waitNamed(t, root, "py.exe", 1), waitNamed(t, root, "python.exe", 1)...)
	t.Cleanup(func() { endLeftovers(started...) })

	// It is the shape it is meant to be: the alias's process is below
	// another command, not below the main process.
	direct, _ := childrenTable()
	if len(direct[root]) == 0 || contains(direct[root], started[0]) {
		t.Fatalf("the alias's process %d is a child of the main process %d: the test is not of a layer in between (%v)", started[0], root, direct[root])
	}
	t.Logf("below the command: %s", names(aliveBelow(root)))

	if err := p.Kill(); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	p.Wait()  //nolint:errcheck // ended by the Kill
	p.Close() //nolint:errcheck
	gone(t, "Kill", started...)
}

// TestEndsWhatAnAliasWasLeftToRun is what Close is for: a command that has
// exited itself, leaving something running. Started through an alias by
// the command itself, it is found by the command's ID, which is held
// until Close is done with it.
func TestEndsWhatAnAliasWasLeftToRun(t *testing.T) {
	py := pyAlias(t)
	p, err := Start(Options{CommandLine: `C:\Windows\System32\cmd.exe /d /s /c "start /b "" ` + py + ` -c "import time; time.sleep(600)""`, NoWindow: true})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Close() //nolint:errcheck // whatever is left
	root := uint32(p.Pid())
	started := append(waitNamed(t, root, "py.exe", 1), waitNamed(t, root, "python.exe", 1)...)
	t.Cleanup(func() { endLeftovers(started...) })

	if code, err := p.Wait(); err != nil || code != 0 {
		t.Fatalf("the command: exit %d, %v; want it to end at once on its own", code, err)
	}
	// Only Close is left to end what it left.
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	gone(t, "Close", started...)
}

// handTree starts, with os/exec, a command that leaves three pings behind,
// outside any job of this package, and returns it as a proc to deal with
// the tree of.
func handTree(t *testing.T) *proc {
	t.Helper()
	// cmd.exe reads its own command line, so it is given as one.
	cmd := exec.Command("cmd.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:       `cmd.exe /d /s /c "start /b ping -n 600 127.0.0.1 & start /b ping -n 600 127.0.0.1 & ping -n 600 127.0.0.1"`,
		CreationFlags: windows.CREATE_NO_WINDOW, HideWindow: true,
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting a tree by hand: %v", err)
	}
	t.Cleanup(func() { cmd.Process.Kill() }) //nolint:errcheck // in case the sweep does not
	pid := uint32(cmd.Process.Pid)
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		t.Fatalf("opening %d: %v", pid, err)
	}
	var created, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exit, &kernel, &user); err != nil {
		t.Fatalf("creation time: %v", err)
	}
	windows.CloseHandle(h) //nolint:errcheck
	// Three pings, and a conhost.exe for the console the command is given.
	waitBelow(t, pid, 3)
	return &proc{id: int(pid), created: created}
}

// TestFreezeTreeHoldsWhatIsBelow: the sweep finds all there is below and
// holds it, and what it holds is ended.
func TestFreezeTreeHoldsWhatIsBelow(t *testing.T) {
	p := handTree(t)
	pid := uint32(p.id)
	before := aliveBelow(pid)
	t.Cleanup(func() { endLeftovers(before...) })

	held := p.freezeTree()
	if len(held) < 3 {
		t.Errorf("held %d processes, want at least the 3 pings below %d", len(held), pid)
	}
	endHeld(held)
	gone(t, "the sweep", before...)
}

// TestFreezeTreeLeavesWhatIsOlder: a process older than the moment the
// walk starts from is not below it, whatever its parent is said to be.
func TestFreezeTreeLeavesWhatIsOlder(t *testing.T) {
	p := handTree(t)
	pid := uint32(p.id)
	before := aliveBelow(pid)
	t.Cleanup(func() { endLeftovers(before...) })

	// An hour from now: nothing alive was created after that.
	older := &proc{id: p.id, created: windows.NsecToFiletime(time.Now().Add(time.Hour).UnixNano())}
	if held := older.freezeTree(); len(held) != 0 {
		for _, h := range held {
			windows.CloseHandle(h) //nolint:errcheck // not this test's to end
		}
		t.Errorf("held %d processes older than the moment the walk starts from", len(held))
	}
	// Nothing started: nothing to hold, and no fault.
	if held := (&proc{}).freezeTree(); len(held) != 0 {
		t.Errorf("a process that was never started has %d below it", len(held))
	}
	endHeld(p.freezeTree())
	gone(t, "the sweep", before...)
}
