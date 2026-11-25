// Package winproc starts child processes whose whole process tree is
// accounted for: Kill ends the tree, and closing the process ends whatever
// the tree left behind.
//
// It exists because os/exec offers neither on Windows. A tree there is a Job
// Object with KILL_ON_JOB_CLOSE, and the child has to be created suspended
// so it joins the job before it can spawn anything that would escape it;
// that needs the thread handle, which os/exec does not expose. Pipes and the
// pseudoconsole (ConPTY) share that one creation path.
package winproc

import (
	"errors"
	"io"
	"sync"
)

// ErrUnsupported is returned for options the platform cannot honor.
var ErrUnsupported = errors.New("winproc: unsupported on this platform")

// ErrClosed is returned by the methods of a process once it has been
// closed.
var ErrClosed = errors.New("winproc: process closed")

// Options describe a child process.
type Options struct {
	// Args is the command line, argv style: Args[0] is the program.
	Args []string
	// CommandLine, when set, is passed to CreateProcess as is, instead of
	// the command line composed from Args. A Windows shell parses its own
	// command line and has no use for the \" that argv escaping produces,
	// so a script handed to one must not go through Args. Windows only.
	CommandLine string
	// Env is the child's whole environment as KEY=value lines. Nil means
	// the parent's.
	Env []string
	// Dir is the working directory. Empty means the parent's.
	Dir string
	// Stdin asks for a pipe the caller can write to. Without it the child
	// reads EOF immediately.
	Stdin bool
	// NoWindow creates the child without a console. It is required for
	// console programs started by a parent that has no console, such as an
	// agent launched at login: without it every child flashes a window.
	NoWindow bool
	// Console attaches the child to a pseudoconsole, a pseudo-terminal on
	// Unix, instead of pipes, for programs that need a terminal. Stdin,
	// Stdout and Stderr are then nil; use ConsoleIn and ConsoleOut.
	Console *ConsoleOptions
}

// ConsoleOptions describe the pseudoconsole a child is attached to.
type ConsoleOptions struct {
	// Cols and Rows are the initial size. Values below one are replaced,
	// since a pseudoconsole rejects empty dimensions.
	Cols, Rows int
}

// ConsoleSupported reports whether a child can be started on a terminal on
// this platform: anywhere on Unix, and on Windows 10 1809 or later.
func ConsoleSupported() bool { return consoleSupported() }

// Process is a started child process.
//
// Wait returns when the main process exits, but the streams only reach EOF
// once nothing in the tree holds them any more, and a process the command
// left behind does. So the order that always works is Wait, Kill (which
// then only ends what is left), EndOutput, read to EOF, Close. What the
// process wrote before it exited is all there to be read after Wait: the
// streams are closed by Close, and by nothing else.
//
// EndOutput is what makes the order the same for a child on a terminal,
// whose output is the terminal's rather than the program's. On Windows the
// terminal has its last words after the program has exited and gives them
// up only when it is closed, so EndOutput closes it there: the output
// stays readable until it has been read to the end. Everywhere else
// EndOutput does nothing, and the streams end on their own.
type Process struct {
	impl      *proc
	closeOnce sync.Once
	closeErr  error
}

// Start launches a child process.
func Start(opts Options) (*Process, error) {
	if len(opts.Args) == 0 && opts.CommandLine == "" {
		return nil, errors.New("winproc: no args")
	}
	p, err := start(opts)
	if err != nil {
		return nil, err
	}
	return &Process{impl: p}, nil
}

// Pid is the main process's ID.
func (p *Process) Pid() int { return p.impl.pid() }

// Stdin is the caller's end of the child's stdin pipe, or nil unless
// Options.Stdin was set. Close it to give the child EOF.
func (p *Process) Stdin() io.WriteCloser { return p.impl.stdin() }

// Stdout and Stderr are the child's output streams, or nil for a console child.
func (p *Process) Stdout() io.ReadCloser { return p.impl.stdout() }
func (p *Process) Stderr() io.ReadCloser { return p.impl.stderr() }

// ConsoleIn and ConsoleOut are the pseudoconsole's streams, or nil for a pipe
// child and once the process has been closed. Take them right after Start:
// after EndOutput there is no ConsoleOut to take. A reader of ConsoleOut
// can bound its reads with deadlines on Unix, where the end of the output
// is an error rather than EOF, the hangup of the terminal. On Windows
// these pipes support no deadlines, and their end is EOF.
func (p *Process) ConsoleIn() io.WriteCloser { return p.impl.consoleIn() }
func (p *Process) ConsoleOut() io.ReadCloser { return p.impl.consoleOut() }

// Resize changes the pseudoconsole's size.
func (p *Process) Resize(cols, rows int) error { return p.impl.resize(cols, rows) }

// Wait blocks until the main process exits and returns its exit code. A
// process killed with Kill reports a non-zero code.
func (p *Process) Wait() (int, error) { return p.impl.wait() }

// Kill ends the whole process tree and reports whether it could. It is
// harmless to call more than once.
func (p *Process) Kill() error { return p.impl.kill() }

// EndOutput lets the output streams reach their end, for a process that
// has exited and whose tree has been killed: call it after Wait and Kill,
// then read each stream to EOF, then Close. See Process for when it does
// something. It is harmless to call more than once.
func (p *Process) EndOutput() { p.impl.endOutput() }

// WholeTree reports whether Kill reaches the whole tree. It is false only
// when the child could not be put in a job, in which case Kill reaches the
// main process alone.
func (p *Process) WholeTree() bool { return p.impl.wholeTree() }

// Close releases the process and ends anything its tree left running, so it
// must come after Wait: closing early is a Kill. It is idempotent.
func (p *Process) Close() error {
	p.closeOnce.Do(func() { p.closeErr = p.impl.close() })
	return p.closeErr
}
