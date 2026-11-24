//go:build !windows

package winproc

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
)

type proc struct {
	cmd  *exec.Cmd
	in   io.WriteCloser // the caller's end of the child's stdin, if any
	out  io.ReadCloser  // the child's stdout
	errS io.ReadCloser  // the child's stderr
}

func start(o Options) (*proc, error) {
	if o.Console != nil {
		return nil, ErrUnsupported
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
	// so one signal to the group reaches the whole tree.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	p := &proc{cmd: cmd}
	var devnull *os.File
	var err error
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

func (p *proc) consoleIn() io.WriteCloser   { return nil }
func (p *proc) consoleOut() io.ReadCloser   { return nil }
func (p *proc) wholeTree() bool             { return true }
func (p *proc) resize(cols, rows int) error { return ErrUnsupported }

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
	// exec's Wait has already closed the pipes' child ends; these are ours.
	for _, c := range []interface{ Close() error }{p.in, p.out, p.errS} {
		if c != nil {
			c.Close()
		}
	}
	p.in, p.out, p.errS = nil, nil, nil
	return nil
}
