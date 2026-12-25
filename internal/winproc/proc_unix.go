//go:build !windows

package winproc

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"
)

type proc struct {
	cmd *exec.Cmd
	// mu guards master, which Close takes away while other methods may still
	// be reading it.
	mu     sync.Mutex
	in     io.WriteCloser // the caller's end of the child's stdin, if any
	out    io.ReadCloser  // the child's stdout
	errS   io.ReadCloser  // the child's stderr
	master *os.File       // the parent's end of the child's terminal, if any; in, out and errS are then nil
}

func start(o Options) (*proc, error) {
	// NoWindow means nothing here, but the combination is refused on every
	// platform, so that a caller cannot come to depend on what Windows
	// rejects.
	if o.Console != nil && (o.Stdin || o.NoWindow) {
		return nil, errors.New("winproc: Console cannot be combined with Stdin or NoWindow")
	}
	if o.CommandLine != "" {
		return nil, ErrUnsupported
	}
	cmd := exec.Command(o.Args[0], o.Args[1:]...)
	if o.Env != nil {
		cmd.Env = o.Env
	}
	if o.Dir != "" {
		cmd.Dir = o.Dir
	}
	// A new session detaches the child from the controlling terminal and
	// from SIGHUP, and makes the child the leader of its own process group,
	// so one signal to the group reaches the whole tree. It is also what
	// lets a console child take its terminal: only a session leader acquires
	// a controlling terminal.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	p := &proc{cmd: cmd}
	var err error
	if o.Console != nil {
		if p.master, err = startOnConsole(cmd, o.Console); err != nil {
			return nil, err
		}
		return p, nil
	}

	// The pipes are made here rather than with Cmd's StdinPipe, StdoutPipe
	// and StderrPipe. Wait closes the ends those hand out as soon as the
	// process exits, and that throws away what the process wrote last: a
	// command that prints a lot and exits at once leaves up to a pipe's
	// worth behind, and a reader has usually not come to the end of it yet.
	// A pipe given to Cmd as an *os.File goes to the child as it is, with
	// no copying in between, and Wait leaves both ends alone. The parent's
	// ends are closed by Close, once the output has been read.
	var childEnds []*os.File
	defer func() {
		// The child's side, once the child has its own copies: while the
		// parent holds an output's write end, that output never reaches EOF.
		for _, f := range childEnds {
			f.Close() //nolint:errcheck // nothing is left to report a failed close to
		}
	}()
	// fail gives up a start that failed part way, closing the parent's ends.
	fail := func(err error) (*proc, error) {
		for _, c := range []io.Closer{p.in, p.out, p.errS} {
			if c != nil {
				c.Close() //nolint:errcheck
			}
		}
		return nil, err
	}
	if o.Stdin {
		r, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		cmd.Stdin, p.in = r, w
		childEnds = append(childEnds, r)
	} else {
		devnull, err := os.OpenFile(os.DevNull, os.O_RDONLY, 0)
		if err != nil {
			return nil, err
		}
		cmd.Stdin = devnull
		childEnds = append(childEnds, devnull)
	}
	if r, w, err := os.Pipe(); err != nil {
		return fail(err)
	} else {
		cmd.Stdout, p.out = w, r
		childEnds = append(childEnds, w)
	}
	if r, w, err := os.Pipe(); err != nil {
		return fail(err)
	} else {
		cmd.Stderr, p.errS = w, r
		childEnds = append(childEnds, w)
	}
	if err := cmd.Start(); err != nil {
		return fail(err)
	}
	return p, nil
}

// The accessors return a nil interface, not an interface holding a nil
// pointer, so callers can compare against nil.

func (p *proc) pid() int { return p.cmd.Process.Pid }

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

// terminal returns the parent's end of the child's terminal: nil for a pipe
// child, and once the process has been closed.
func (p *proc) terminal() *os.File {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.master
}

// Both console streams are the master, and ConsoleOut has to be that *os.File
// itself: the caller sets deadlines on it.
func (p *proc) consoleIn() io.WriteCloser {
	if m := p.terminal(); m != nil {
		return m
	}
	return nil
}

func (p *proc) consoleOut() io.ReadCloser {
	if m := p.terminal(); m != nil {
		return m
	}
	return nil
}

// endOutput has nothing to do here: a terminal's output is the program's
// own, and it ends on its own once nothing holds the terminal, with the
// hangup of the terminal as the reader's last read. Closing the master
// now, under a reader, would take what the program wrote and the reader
// has not come to yet.
func (p *proc) endOutput() {}

func (p *proc) wholeTree() bool { return true }

func (p *proc) resize(cols, rows int) error {
	m := p.terminal()
	if m == nil {
		return ErrUnsupported
	}
	if cols <= 0 || rows <= 0 {
		return fmt.Errorf("winproc: terminal size %dx%d is empty", cols, rows)
	}
	return setWinsize(m, cols, rows)
}

func (p *proc) wait() (int, error) {
	err := p.cmd.Wait()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	if err != nil {
		return 0, err
	}
	return 0, nil
}

func (p *proc) kill() error {
	// The negative ID signals the whole process group.
	if err := killGroup(p.cmd.Process.Pid); err != nil {
		return p.cmd.Process.Kill()
	}
	return nil
}

// killGroup ends every process of the group.
//
// On macOS one signal is not enough. A process that is just being forked
// joins the group behind the signal's back, and lives on: about one time in
// twenty for a shell killed as it starts a command. So the group is
// signalled until nothing in it is left to signal, which macOS reports as an
// error even while the main process waits to be reaped. Forking takes a
// moment and its parent is dying, so this ends at once; the bound is for a
// process that the system does not let go of.
func killGroup(pgid int) error {
	err := syscall.Kill(-pgid, syscall.SIGKILL)
	if err != nil || runtime.GOOS != "darwin" {
		return err
	}
	for deadline := time.Now().Add(200 * time.Millisecond); time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
		if syscall.Kill(-pgid, syscall.SIGKILL) != nil {
			break
		}
	}
	return nil
}

func (p *proc) close() error {
	// End whatever the tree left behind, as closing the job does on Windows:
	// a service the command started and then exited from keeps running in
	// the group otherwise. After Wait the main process is gone, so this
	// only reaches such leftovers; before Wait it is a Kill.
	killGroup(p.cmd.Process.Pid) //nolint:errcheck // ESRCH means nothing is left
	// Take the terminal away under the lock, so that a concurrent Resize
	// sees it gone rather than the file Close is about to close.
	p.mu.Lock()
	master := p.master
	p.master = nil
	p.mu.Unlock()
	// Closing the master releases a reader blocked in ConsoleOut. The parent's
	// copy of the slave went at Start, so this is the only end left to close.
	if master != nil {
		master.Close() //nolint:errcheck // nothing is left to report a failed close to
	}
	// The pipes' child ends went at Start, as soon as the child had its
	// own copies; these, the parent's ends, are what is left to close.
	// They are taken away under the lock too: a request may be asking for
	// one as the task ends.
	p.mu.Lock()
	ends := []io.Closer{p.in, p.out, p.errS}
	p.in, p.out, p.errS = nil, nil, nil
	p.mu.Unlock()
	for _, f := range ends {
		if f != nil {
			f.Close() //nolint:errcheck // nothing is left to report a failed close to
		}
	}
	return nil
}

// consoleSupported reports whether a child can be attached to a terminal
// here: every Unix has pseudo-terminals.
func consoleSupported() bool { return true }
