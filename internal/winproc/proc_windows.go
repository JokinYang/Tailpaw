//go:build windows

package winproc

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The process creation path is adapted from tailcat's tailcat_ssh_windows.go
// (pseudoconsole, environment block, inherited Ctrl-C flag), with the Job
// Object and the suspended start added.
// Copyright (c) Tailscale Inc & contributors, BSD-3-Clause.

var (
	kernel32                      = windows.NewLazySystemDLL("kernel32.dll")
	procUpdateProcThreadAttribute = kernel32.NewProc("UpdateProcThreadAttribute")
	procSetConsoleCtrlHandler     = kernel32.NewProc("SetConsoleCtrlHandler")

	// conPTYAvailable reports whether this Windows version has the
	// pseudoconsole API (Windows 10 1809 or later).
	conPTYAvailable = sync.OnceValue(func() bool {
		return procCreatePseudoConsole.Find() == nil
	})
)

// clearInheritedCtrlCIgnore clears this process's "ignore Ctrl-C" console
// flag, which children inherit. The agent can itself inherit it from
// whatever launched it (OpenSSH's sshd sets it on the shells it starts),
// and a child that inherits it never receives console Ctrl-C events.
var clearInheritedCtrlCIgnore = sync.OnceFunc(func() {
	procSetConsoleCtrlHandler.Call(0, 0)
})

type proc struct {
	id         int
	procHandle windows.Handle
	job        windows.Handle
	inJob      bool
	// created is when the main process was created: nothing below it can
	// be older.
	created windows.Filetime
	// mu guards procHandle, job, inJob and console, which Close takes
	// away while other methods may still be reading them.
	mu sync.Mutex
	// endMu has Kill and Close end the tree one at a time: each works
	// through handles the other would otherwise close under it.
	endMu   sync.Mutex
	in      *os.File // the caller's end of the child's stdin, if any
	out     *os.File // the child's stdout
	errS    *os.File // the child's stderr
	console *conPTY  // set for a console child; in, out and errS are then nil
}

// handles returns the process and job handles, zero once the process has
// been closed.
func (p *proc) handles() (procHandle, job windows.Handle, inJob bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.procHandle, p.job, p.inJob
}

// conpty returns the pseudoconsole: nil for a pipe child, and once closed.
func (p *proc) conpty() *conPTY {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.console
}

// The accessors return a nil interface, not an interface holding a nil
// *os.File, so callers can compare against nil.

func (p *proc) pid() int { return p.id }

func (p *proc) stdin() io.WriteCloser {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.in == nil {
		return nil
	}
	return p.in
}

func (p *proc) stdout() io.ReadCloser {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.out == nil {
		return nil
	}
	return p.out
}

func (p *proc) stderr() io.ReadCloser {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.errS == nil {
		return nil
	}
	return p.errS
}

func (p *proc) consoleIn() io.WriteCloser {
	c := p.conpty()
	if c == nil {
		return nil
	}
	return c.inWrite
}

func (p *proc) consoleOut() io.ReadCloser {
	c := p.conpty()
	if c == nil {
		return nil
	}
	return c.output()
}

func (p *proc) resize(cols, rows int) error {
	c := p.conpty()
	if c == nil {
		return ErrUnsupported
	}
	return c.Resize(cols, rows)
}

func (p *proc) wholeTree() bool { return p.inJob }

func start(o Options) (*proc, error) {
	if o.Console != nil && (o.Stdin || o.NoWindow) {
		return nil, errors.New("winproc: Console cannot be combined with Stdin or NoWindow")
	}
	clearInheritedCtrlCIgnore()

	cmdline, err := windows.UTF16FromString(o.CommandLine)
	if err != nil {
		return nil, fmt.Errorf("winproc: command line: %w", err)
	}
	if o.CommandLine == "" {
		if cmdline, err = windows.UTF16FromString(windows.ComposeCommandLine(o.Args)); err != nil {
			return nil, fmt.Errorf("winproc: command line: %w", err)
		}
	}
	var dir *uint16
	if o.Dir != "" {
		if dir, err = windows.UTF16PtrFromString(o.Dir); err != nil {
			return nil, fmt.Errorf("winproc: working directory: %w", err)
		}
	}
	env, err := envBlock(o.Env)
	if err != nil {
		return nil, err
	}

	p := &proc{}
	// The job exists before the child does, so the child can join it.
	if err := p.createJob(); err != nil {
		return nil, err
	}
	started := false
	defer func() {
		if !started {
			p.close()
		}
	}()

	// Exactly one start attribute is used: the handle list for a pipe
	// child, the pseudoconsole for a console child.
	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return nil, fmt.Errorf("winproc: attribute list: %w", err)
	}
	defer attrs.Delete()

	flags := uint32(windows.CREATE_SUSPENDED | windows.CREATE_UNICODE_ENVIRONMENT | windows.EXTENDED_STARTUPINFO_PRESENT)
	si := &windows.StartupInfoEx{
		// STARTF_USESTDHANDLES with the handles left NULL keeps a console
		// child from inheriting this process's console handles; without it
		// the child's output bypasses the pseudoconsole.
		StartupInfo: windows.StartupInfo{
			Cb:    uint32(unsafe.Sizeof(windows.StartupInfoEx{})),
			Flags: windows.STARTF_USESTDHANDLES,
		},
		ProcThreadAttributeList: attrs.List(),
	}
	var childHandles []windows.Handle
	inherit := false
	if o.Console != nil {
		cp, err := newConPTY(o.Console)
		if err != nil {
			return nil, err
		}
		p.console = cp
		if err := setPseudoConsoleAttr(attrs.List(), cp.hpc); err != nil {
			return nil, err
		}
	} else {
		inherit = true
		// A pipe child goes in a process group of its own, so that a Ctrl-C
		// this process receives is not also delivered to it. A child on a
		// terminal must not have that: a new group is switched off to
		// Ctrl-C by the system, and an interrupt typed on the terminal is
		// exactly what the program on it has to receive (measured: with the
		// flag, the byte for Ctrl-C never reaches the program).
		flags |= windows.CREATE_NEW_PROCESS_GROUP
		var inR, outW, errW windows.Handle
		if o.Stdin {
			var inW windows.Handle
			if inW, inR, err = pipeForChild(false); err != nil {
				return nil, err
			}
			p.in = os.NewFile(uintptr(inW), "stdin")
		} else if inR, err = nilHandle(); err != nil {
			return nil, err
		}
		var outR, errR windows.Handle
		if outR, outW, err = pipeForChild(true); err != nil {
			return nil, err
		}
		if errR, errW, err = pipeForChild(true); err != nil {
			return nil, err
		}
		childHandles = []windows.Handle{inR, outW, errW}
		if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
			unsafe.Pointer(&childHandles[0]), uintptr(len(childHandles)*int(unsafe.Sizeof(childHandles[0])))); err != nil {
			return nil, fmt.Errorf("winproc: handle list: %w", err)
		}
		// Only the listed handles are inherited, so a concurrently started
		// sibling cannot leak one of ours.
		si.StdInput, si.StdOutput, si.StdErr = inR, outW, errW
		p.out = os.NewFile(uintptr(outR), "stdout")
		p.errS = os.NewFile(uintptr(errR), "stderr")
		if o.NoWindow {
			flags |= windows.CREATE_NO_WINDOW
		}
	}

	var pi windows.ProcessInformation
	err = windows.CreateProcess(nil, &cmdline[0], nil, nil, inherit, flags, env, dir, &si.StartupInfo, &pi)
	for _, h := range childHandles {
		windows.CloseHandle(h) // the child has its own copies now
	}
	if err != nil {
		return nil, fmt.Errorf("winproc: CreateProcess: %w", err)
	}
	p.procHandle = pi.Process
	p.id = int(pi.ProcessId)
	var exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(pi.Process, &p.created, &exit, &kernel, &user); err != nil {
		windows.TerminateProcess(pi.Process, 1) //nolint:errcheck // it must not run on unaccounted for
		windows.ResumeThread(pi.Thread)         //nolint:errcheck
		return nil, fmt.Errorf("winproc: when the child started: %w", err)
	}

	// The child is suspended: put it in the job before it runs anything.
	if err := windows.AssignProcessToJobObject(p.job, pi.Process); err != nil {
		// Degraded, not failed: Kill then reaches the main process only.
		p.inJob = false
	} else {
		p.inJob = true
	}
	windows.ResumeThread(pi.Thread)
	windows.CloseHandle(pi.Thread)

	started = true
	return p, nil
}

// createJob makes the job every child of this process tree lives in. Its
// only limit is the one that matters here: closing the handle ends every
// process still in it.
func (p *proc) createJob() error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return fmt.Errorf("winproc: CreateJobObject: %w", err)
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return fmt.Errorf("winproc: SetInformationJobObject: %w", err)
	}
	p.job = job
	return nil
}

func (p *proc) wait() (int, error) {
	h, _, _ := p.handles()
	if h == 0 {
		return 0, ErrClosed
	}
	if _, err := windows.WaitForSingleObject(h, windows.INFINITE); err != nil {
		return 0, fmt.Errorf("winproc: waiting for process: %w", err)
	}
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return 0, fmt.Errorf("winproc: exit code: %w", err)
	}
	return int(code), nil
}

func (p *proc) kill() error {
	p.endMu.Lock()
	defer p.endMu.Unlock()
	h, job, inJob := p.handles()
	if h == 0 {
		return ErrClosed
	}
	// The tree is dealt with while it can still be found, and before the
	// job takes its parents away: see tree_windows.go. Nothing is reported
	// of it, since the job's result is the answer to what went wrong where
	// it can.
	suspendRoot(h)
	held := p.freezeTree()
	var err error
	if inJob {
		err = windows.TerminateJobObject(job, 1)
	} else {
		err = windows.TerminateProcess(h, 1)
	}
	if err != nil {
		resume(h) //nolint:errcheck // not ended after all: it must not be left held either
	}
	endHeld(held)
	return err
}

// endOutput closes the terminal of a console child, which is what makes
// its output end: the console host then writes its last words and gives up
// the pipe. The output stays readable to its end (see conPTY.output). The
// terminal is taken under the lock, so that a Resize called concurrently
// sees it gone rather than closing what was just closed, and close finds
// nothing left to close.
func (p *proc) endOutput() {
	p.mu.Lock()
	console := p.console
	p.console = nil
	p.mu.Unlock()
	if console != nil {
		console.Close()
	}
}

func (p *proc) close() error {
	// Take the handles away under the lock, so that a method called
	// concurrently, a Resize or a Kill, sees them gone rather than using
	// a closed handle, which Windows may have handed to something else.
	p.mu.Lock()
	console, job, h := p.console, p.job, p.procHandle
	p.console, p.job, p.procHandle = nil, 0, 0
	p.mu.Unlock()

	// The terminal is still here unless EndOutput closed it. Closing it
	// now ends the console, and whatever still runs on it.
	if console != nil {
		console.Close()
	}

	// One at a time with Kill: each ends the tree through these handles,
	// and a handle Close has let go of may be anything by then.
	p.endMu.Lock()
	defer p.endMu.Unlock()
	// What is left of the tree is held still and found while its parents
	// are still listed: see tree_windows.go.
	suspendRoot(h)
	held := p.freezeTree()
	// Closing the job ends whatever the tree left behind, such as a service
	// the command started and then exited from.
	if job != 0 {
		windows.CloseHandle(job)
	}
	endHeld(held)
	if h != 0 {
		// A main process the job did not hold was never Close's to end: it
		// goes on, and must not be left held.
		if st, err := windows.WaitForSingleObject(h, 0); err == nil && st == uint32(windows.WAIT_TIMEOUT) {
			resume(h) //nolint:errcheck // the best that can be done for it
		}
		windows.CloseHandle(h)
	}
	p.mu.Lock()
	ends := []*os.File{p.in, p.out, p.errS}
	p.in, p.out, p.errS = nil, nil, nil
	p.mu.Unlock()
	for _, f := range ends {
		if f != nil {
			f.Close()
		}
	}
	return nil
}

// pipeForChild creates a pipe. The child's end stays inheritable; the
// parent's end does not, so it cannot leak into another child.
func pipeForChild(childWrites bool) (parentEnd, childEnd windows.Handle, err error) {
	sa := &windows.SecurityAttributes{InheritHandle: 1, Length: 8}
	var r, w windows.Handle
	if err := windows.CreatePipe(&r, &w, sa, 0); err != nil {
		return 0, 0, fmt.Errorf("winproc: CreatePipe: %w", err)
	}
	parentEnd, childEnd = r, w
	if !childWrites {
		parentEnd, childEnd = w, r
	}
	if err := windows.SetHandleInformation(parentEnd, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		windows.CloseHandle(r)
		windows.CloseHandle(w)
		return 0, 0, fmt.Errorf("winproc: SetHandleInformation: %w", err)
	}
	return parentEnd, childEnd, nil
}

// nilHandle returns an inheritable read handle on NUL: an endless EOF.
func nilHandle() (windows.Handle, error) {
	nul, _ := windows.UTF16PtrFromString("NUL")
	sa := &windows.SecurityAttributes{InheritHandle: 1, Length: 8}
	h, err := windows.CreateFile(nul, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, sa, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return 0, fmt.Errorf("winproc: opening NUL: %w", err)
	}
	return h, nil
}

// envBlock turns KEY=value lines into the UTF-16, NUL-separated,
// double-NUL-terminated block CreateProcess expects. Nil means the parent's
// environment.
//
// Windows environment keys are case-insensitive and the block must not
// repeat one, so a later entry (such as an override appended after the
// parent's environment) replaces an earlier one. The parent's environment is
// kept whole: a Windows child needs SystemRoot, TEMP and friends to work.
func envBlock(env []string) (*uint16, error) {
	if env == nil {
		env = os.Environ()
	}
	seen := make(map[string]int) // uppercased key -> index in list
	var list []string
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		uk := strings.ToUpper(k)
		if i, dup := seen[uk]; dup {
			list[i] = kv
		} else {
			seen[uk] = len(list)
			list = append(list, kv)
		}
	}
	var block []uint16
	for _, kv := range list {
		u, err := windows.UTF16FromString(kv) // NUL-terminated
		if err != nil {
			return nil, fmt.Errorf("winproc: environment entry %q: %w", kv, err)
		}
		block = append(block, u...)
	}
	block = append(block, 0)
	return &block[0], nil
}

// setPseudoConsoleAttr sets the pseudoconsole attribute on the list. It
// calls UpdateProcThreadAttribute directly rather than through the
// x/sys/windows wrapper: the attribute's value is the pseudoconsole handle
// itself rather than a pointer, and converting a handle to the wrapper's
// unsafe.Pointer argument trips go vet's unsafeptr check.
func setPseudoConsoleAttr(list *windows.ProcThreadAttributeList, hpc windows.Handle) error {
	r1, _, e1 := procUpdateProcThreadAttribute.Call(
		uintptr(unsafe.Pointer(list)),
		0,
		windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
		uintptr(hpc),
		unsafe.Sizeof(hpc),
		0, 0)
	if r1 == 0 {
		return fmt.Errorf("winproc: UpdateProcThreadAttribute(PSEUDOCONSOLE): %w", e1)
	}
	return nil
}

// consoleSupported reports whether a child can be attached to a terminal
// here: Windows 10 1809 or later has the pseudoconsole API.
func consoleSupported() bool { return conPTYAvailable() }
