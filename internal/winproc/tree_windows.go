//go:build windows

package winproc

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A child is in the job its parent is in, so ending the job ends everything
// a command started. Not so what starts through an app execution alias,
// the py.exe, python.exe, winget.exe or ubuntu.exe of WindowsApps: Windows
// starts that in a job of the system's own, outside the one the command
// was started in. Measured on Windows 11 with the Python install manager's
// py.exe: cmd.exe and its conhost.exe in the task's job, the py.exe and
// python.exe below them not in it, and both alive after Kill and Close.
//
// So the job is not the whole answer. What is below the main process, by
// parent, is dealt with by hand as well, and before the job is ended, not
// after. The walk is through the processes alive, each found by its
// parent's ID, and ending the job takes the parents away: what the job
// holds exits at once and is gone from the listing, and an alias's process
// beyond one of them is not to be found any more (measured: py.exe and
// python.exe below cmd.exe below pwsh, missed six times in seven).
//
// What the walk finds is suspended, not ended. A process ended by hand
// lets its parent run on to the next line of the command, which may start
// something else; and something an alias was in the middle of starting has
// not appeared yet. Suspended, nothing in the tree runs or starts anything
// after the first pass, and the listing is taken again until nothing new
// is below. Then the job is ended, which takes all it holds at once, and
// what it does not hold is ended through the handles that hold it: an ID
// is not used again while a handle to its process is open.
//
// The walk is exact as to what it finds: a process is taken for the
// command's only if it was created no earlier than its parent, and no
// later than the listing it was met in. What it cannot find is a process
// an alias started for a parent that has since exited on its own, such as
// py.exe started by a cmd.exe that went on to exit at once. Nothing lists
// it as below anything: its parent is gone. In the job such a process
// ends with the job; through an alias, it stays.
//
// The main process's own handle is held until all this is done, in Close:
// its children are found by its ID, running or not.

const (
	// treePasses is how often what is left below the main process is
	// looked for again, after the first pass held everything that was
	// there: what an alias had in hand to start may still be coming up.
	treePasses = 4
	// treeSettle is how long a pass waits before the next.
	treeSettle = 20 * time.Millisecond
	// treeSlack is what a creation time may differ from this process's
	// clock by: the two read the same clock through different paths.
	treeSlack = 50 * time.Millisecond
)

var (
	ntdll            = windows.NewLazySystemDLL("ntdll.dll")
	ntSuspendProcess = ntdll.NewProc("NtSuspendProcess")
	ntResumeProcess  = ntdll.NewProc("NtResumeProcess")
)

// suspendRoot holds the main process still while its tree is dealt with,
// when it still runs: nothing can then appear below it. One that has
// exited cannot be held, and need not be.
func suspendRoot(h windows.Handle) {
	if h != 0 {
		suspend(h) //nolint:errcheck // see above
	}
}

func suspend(h windows.Handle) error { return ntStatusCall(ntSuspendProcess, h) }
func resume(h windows.Handle) error  { return ntStatusCall(ntResumeProcess, h) }

func ntStatusCall(proc *windows.LazyProc, h windows.Handle) error {
	r, _, _ := proc.Call(uintptr(h))
	if r != 0 {
		return windows.NTStatus(r)
	}
	return nil
}

// freezeTree suspends every process running below the main process and
// returns the handles that hold them, to be ended by endHeld once the job
// has been dealt with.
func (p *proc) freezeTree() (held []windows.Handle) {
	if p.id == 0 {
		return nil // nothing was started
	}
	pid := uint32(p.id)
	seen := map[uint32]bool{pid: true} // IDs held cannot close a loop; these are the ones that are
	for pass := 0; pass < treePasses; pass++ {
		children, err := childrenTable()
		if err != nil {
			return held
		}
		// Everything in the table was created before this moment.
		latest := time.Now().Add(treeSlack)
		found := 0
		var walk func(id uint32, parentCreated windows.Filetime)
		walk = func(id uint32, parentCreated windows.Filetime) {
			for _, c := range children[id] {
				if seen[c] {
					continue
				}
				h, created, ok := openSince(c, parentCreated, latest)
				if !ok {
					// Gone, or not the command's; or too new to tell, which
					// the next pass finds if it is.
					continue
				}
				seen[c] = true
				found++
				suspend(h) //nolint:errcheck // ended all the same, or let go below
				held = append(held, h)
				walk(c, created)
			}
		}
		walk(pid, p.created)
		if found == 0 {
			return held
		}
		time.Sleep(treeSettle)
	}
	return held
}

// endHeld ends what freezeTree holds and lets go of it. What could not be
// ended is let run again: to leave it suspended would be worse than to
// leave it.
func endHeld(held []windows.Handle) {
	for i := len(held) - 1; i >= 0; i-- { // what was started last goes first
		if windows.TerminateProcess(held[i], 1) != nil {
			resume(held[i]) //nolint:errcheck // the best that can be done for it
		}
		windows.CloseHandle(held[i]) //nolint:errcheck // done with it
	}
}

// childrenTable lists the processes alive by parent: which started which.
// A process that has exited is not in it, whoever still holds a handle to
// it; its children are, under its ID.
func childrenTable() (map[uint32][]uint32, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snapshot) //nolint:errcheck
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	children := map[uint32][]uint32{}
	for err := windows.Process32First(snapshot, &pe); err == nil; err = windows.Process32Next(snapshot, &pe) {
		children[pe.ParentProcessID] = append(children[pe.ParentProcessID], pe.ProcessID)
	}
	return children, nil
}

// openSince opens the process pid, to hold and end it, if it is running
// and was created between after and before: a child is never older than
// its parent, and one created after the listing is too new to say whether
// it is that or an ID set free since.
func openSince(pid uint32, after windows.Filetime, before time.Time) (h windows.Handle, created windows.Filetime, ok bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|
		windows.PROCESS_SUSPEND_RESUME|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return 0, windows.Filetime{}, false // gone already, or not this user's
	}
	fail := func() (windows.Handle, windows.Filetime, bool) {
		windows.CloseHandle(h) //nolint:errcheck
		return 0, windows.Filetime{}, false
	}
	var exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exit, &kernel, &user); err != nil {
		return fail()
	}
	// One that has exited has nothing left to end in it.
	if st, err := windows.WaitForSingleObject(h, 0); err != nil || st != uint32(windows.WAIT_TIMEOUT) {
		return fail()
	}
	if created.Nanoseconds() < after.Nanoseconds() || time.Unix(0, created.Nanoseconds()).After(before) {
		return fail()
	}
	return h, created, true
}
