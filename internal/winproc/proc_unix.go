//go:build !windows

package winproc

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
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

	var devnull *os.File
	if o.Stdin {
		if p.in, err = cmd.StdinPipe(); err != nil {
			return nil, err
		}
	} else {
		if devnull, err = os.OpenFile(os.DevNull, os.O_RDONLY, 0); err != nil {
			return nil, err
		}
		cmd.Stdin = devnull
	}
	if p.out, err = cmd.StdoutPipe(); err != nil {
		devnull.Close()
		return nil, err
	}
	if p.errS, err = cmd.StderrPipe(); err != nil {
		devnull.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		devnull.Close()
		return nil, err
	}
	devnull.Close() // the child has its own copy
	return p, nil
}

// The accessors return a nil interface, not an interface holding a nil
// pointer, so callers can compare against nil.

func (p *proc) pid() int { return p.cmd.Process.Pid }

func (p *proc) stdin() io.WriteCloser {
	if p.in == nil {
		return nil
	}
	return p.in
}

func (p *proc) stdout() io.ReadCloser {
	if p.out == nil {
		return nil
	}
	return p.out
}

func (p *proc) stderr() io.ReadCloser {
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
	if err := syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL); err != nil {
		return p.cmd.Process.Kill()
	}
	return nil
}

func (p *proc) close() error {
	// End whatever the tree left behind, as closing the job does on Windows:
	// a service the command started and then exited from keeps running in
	// the group otherwise. After Wait the main process is gone, so this
	// only reaches such leftovers; before Wait it is a Kill.
	syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL) //nolint:errcheck // ESRCH means nothing is left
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
	// exec's Wait has already closed the pipes' child ends; these are ours.
	for _, c := range []interface{ Close() error }{p.in, p.out, p.errS} {
		if c != nil {
			c.Close()
		}
	}
	p.in, p.out, p.errS = nil, nil, nil
	return nil
}

// consoleSupported reports whether a child can be attached to a terminal
// here: every Unix has pseudo-terminals.
func consoleSupported() bool { return true }
