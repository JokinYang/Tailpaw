package tasks

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"tailpaw/internal/shellrun"
	"tailpaw/internal/winproc"
)

// killSettle bounds how long Kill waits for the task to be finished after
// the process was killed: the tree is ended and the streams are drained
// in that time, or something escaped and the task ends without them.
const killSettle = 15 * time.Second

// Task is one running or finished command.
type Task struct {
	id      ID
	reg     *Registry
	spec    Spec
	timeout time.Duration

	mu          sync.Mutex
	status      Status
	outcome     Outcome
	exitCode    *int
	startedAt   time.Time
	finishedAt  time.Time
	timedOut    bool
	killed      bool
	errMsg      string
	streams     map[Stream]*stream
	proc        *winproc.Process
	timer       *time.Timer
	stdinClosed bool

	pumps  sync.WaitGroup
	doneCh chan struct{}
}

func newTask(spec Spec, timeout time.Duration, r *Registry) *Task {
	t := &Task{
		id: newID(), reg: r, spec: spec, timeout: timeout,
		status: StatusQueued, streams: map[Stream]*stream{}, doneCh: make(chan struct{}),
	}
	if spec.TTY != nil {
		t.streams[TTY] = r.newStream(t.id, TTY)
	} else {
		t.streams[Stdout] = r.newStream(t.id, Stdout)
		t.streams[Stderr] = r.newStream(t.id, Stderr)
	}
	return t
}

// newID returns a short, unique, file-name-safe id.
func newID() ID {
	var b [8]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails on a supported platform
	return ID(strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:])))
}

func (r *Registry) newStream(id ID, st Stream) *stream {
	var path string
	if r.dir != "" && r.lim.SpillBytes > 0 {
		path = filepath.Join(r.dir, string(id)+"."+string(st))
	}
	return newStream(path, r.lim.RingBytes, r.lim.SpillBytes)
}

// ID returns the task's id.
func (t *Task) ID() ID { return t.id }

// Status returns the task's status.
func (t *Task) Status() Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.status
}

func (t *Task) doneAt() time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.finishedAt
}

// setStatus records the task's status.
func (t *Task) setStatus(st Status) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.status = st
}

// Info returns a snapshot of the task.
func (t *Task) Info() Info {
	t.mu.Lock()
	defer t.mu.Unlock()
	shell := string(t.spec.Shell)
	if shell == "" {
		shell = string(shellrun.Default())
	}
	info := Info{
		ID: t.id, Status: t.status, Outcome: t.outcome, ExitCode: t.exitCode,
		Command: t.spec.Command, Shell: shell, Dir: t.spec.Dir,
		StartedAt: t.startedAt, FinishedAt: t.finishedAt,
		TimedOut: t.timedOut, TTY: t.spec.TTY != nil, Error: t.errMsg,
	}
	if s, ok := t.streams[Stdout]; ok {
		info.StdoutBytes = s.length()
	}
	if s, ok := t.streams[Stderr]; ok {
		info.StderrBytes = s.length()
	}
	if t.status != StatusFinished {
		info.Outcome, info.FinishedAt = "", time.Time{}
	}
	return info
}

// Read returns what the stream holds from offset on. It never blocks.
func (t *Task) Read(st Stream, offset int64, max int) Chunk {
	if offset < 0 {
		offset = 0
	}
	t.mu.Lock()
	s := t.streams[st]
	t.mu.Unlock()
	if s == nil {
		return Chunk{Start: offset, Next: offset, EOF: true}
	}
	return s.read(offset, max)
}

// Length is how many bytes the stream has received. A stream the task does
// not have has length 0.
func (t *Task) Length(st Stream) int64 {
	t.mu.Lock()
	s := t.streams[st]
	t.mu.Unlock()
	if s == nil {
		return 0
	}
	return s.length()
}

// WaitOutput long-polls one stream: it returns once there is something
// after the given offset, or the stream has ended, or ctx ends. When ctx
// ends first, the chunk may be empty and carry ctx.Err().
func (t *Task) WaitOutput(ctx context.Context, st Stream, after int64) (Chunk, error) {
	if after < 0 {
		after = 0
	}
	t.mu.Lock()
	s := t.streams[st]
	t.mu.Unlock()
	if s == nil {
		return Chunk{Start: after, Next: after, EOF: true}, nil
	}
	for {
		c := s.read(after, 0)
		if c.Next > after || c.EOF {
			return c, nil
		}
		if err := ctx.Err(); err != nil {
			return c, err
		}
		changed := s.changed()
		select {
		case <-changed:
		case <-ctx.Done():
			// Data may have arrived along with the deadline; look once more.
			if c := s.read(after, 0); c.Next > after || c.EOF {
				return c, nil
			}
			return c, ctx.Err()
		}
	}
}

// WaitFinished returns the task's final state once it has finished, or
// the current state with ctx.Err() when ctx ends first.
func (t *Task) WaitFinished(ctx context.Context) (Info, error) {
	select {
	case <-t.doneCh:
		return t.Info(), nil
	case <-ctx.Done():
		return t.Info(), ctx.Err()
	}
}

// WriteInput sends bytes to the task's stdin, or its terminal. It needs
// Spec.Stdin for a task without a terminal.
func (t *Task) WriteInput(p []byte) (int, error) {
	w, err := t.input()
	if err != nil {
		return 0, err
	}
	return w.Write(p)
}

// CloseInput gives the task EOF on its stdin. A task that was not started
// with one is ErrStdinNotOpen. What is asked for is a state, the input at
// its end, so nothing else is an error: one whose input is at EOF already,
// closed before or by the task ending, is left as it is, and one still
// queued gets EOF the moment it starts. A terminal that was not started
// yet has no input to close, and is ErrNotStarted.
func (t *Task) CloseInput() error {
	t.mu.Lock()
	if t.spec.TTY == nil && !t.spec.Stdin {
		t.mu.Unlock()
		return ErrStdinNotOpen
	}
	var w io.WriteCloser
	switch {
	case t.stdinClosed || t.status == StatusFinished:
		t.mu.Unlock()
		return nil
	case t.status != StatusRunning || t.proc == nil:
		// Queued. Taken under the lock: a process that ended in the
		// meantime has no stdin left to close.
		if t.spec.TTY != nil {
			t.mu.Unlock()
			return ErrNotStarted
		}
	case t.spec.TTY != nil:
		w = t.proc.ConsoleIn()
	default:
		w = t.proc.Stdin()
	}
	t.stdinClosed = true
	t.mu.Unlock()
	if w == nil {
		return nil // queued, or ended: launch gives a queued task its EOF
	}
	if err := w.Close(); err != nil && !errors.Is(err, fs.ErrClosed) {
		return err
	}
	return nil
}

// input is where the task's input goes. A task that was not started with
// stdin is ErrStdinNotOpen; one whose stdin was closed, or that finished,
// is ErrClosed; one still queued, with no process yet, is ErrNotStarted.
func (t *Task) input() (io.WriteCloser, error) {
	t.mu.Lock()
	proc, status, closed := t.proc, t.status, t.stdinClosed
	t.mu.Unlock()
	if t.spec.TTY == nil && !t.spec.Stdin {
		return nil, ErrStdinNotOpen
	}
	switch {
	case closed || status == StatusFinished:
		return nil, ErrClosed
	case status != StatusRunning || proc == nil:
		return nil, ErrNotStarted
	}
	if t.spec.TTY != nil {
		return proc.ConsoleIn(), nil
	}
	return proc.Stdin(), nil
}

// Resize changes the size of the task's terminal. A task that has no
// terminal is ErrNotTTY; one whose terminal is gone, because the task has
// finished or was not started yet, is ErrClosed.
func (t *Task) Resize(cols, rows int) error {
	t.mu.Lock()
	proc, status := t.proc, t.status
	t.mu.Unlock()
	if t.spec.TTY == nil {
		return ErrNotTTY
	}
	if proc == nil || status != StatusRunning {
		return ErrClosed
	}
	return proc.Resize(cols, rows)
}

// Kill ends the task and whatever it started. It is harmless to call more
// than once, and on a finished task.
func (t *Task) Kill() error {
	t.mu.Lock()
	switch t.status {
	case StatusFinished:
		t.mu.Unlock()
		return nil
	case StatusQueued:
		t.killed, t.outcome = true, OutcomeKilled
		t.finishLocked()
		t.mu.Unlock()
		return nil
	}
	t.killed = true
	proc := t.proc
	t.mu.Unlock()
	if proc == nil {
		return nil
	}
	if err := proc.Kill(); err != nil {
		return err
	}
	// The task is finished once its output has been collected, and a caller
	// of Kill expects to see that final state, not a task still running.
	select {
	case <-t.doneCh:
	case <-time.After(killSettle):
	}
	return nil
}

// wholeTree says whether ending the process ends everything it starts. A
// variable so that a test can have it say no, which no run of the tests
// can bring about at will.
var wholeTree = func(p *winproc.Process) bool { return p.WholeTree() }

// launch starts the process and its pumps. It is called with the
// registry's slot already reserved.
func (t *Task) launch() error {
	var proc *winproc.Process
	var err error
	if t.spec.TTY != nil {
		proc, err = startOnConsole(t.spec)
	} else {
		proc, err = shellrun.Start(t.spec.shellSpec())
	}
	if err != nil {
		return err
	}
	t.mu.Lock()
	t.proc = proc
	t.status = StatusRunning
	t.startedAt = t.reg.now()
	// Kill may have arrived after the slot was taken but before there was
	// a process to kill. So may the end of the input.
	killed, stdinClosed := t.killed, t.stdinClosed
	t.mu.Unlock()
	if killed {
		proc.Kill() //nolint:errcheck
	}
	if stdinClosed && t.spec.TTY == nil {
		// Asked for while the task was queued: the process reads EOF from
		// its first read on.
		proc.Stdin().Close() //nolint:errcheck // a stdin already gone is at its end
	}
	// Said as the task starts, while there is time to act on it: a command
	// that goes on to start something of its own leaves it running after
	// the task is ended.
	if !wholeTree(proc) && t.reg.Degraded != nil {
		t.reg.Degraded(t)
	}

	if t.timeout > 0 {
		t.timer = time.AfterFunc(t.timeout, func() {
			t.mu.Lock()
			if t.status != StatusRunning {
				t.mu.Unlock()
				return
			}
			t.timedOut, t.killed = true, true
			t.mu.Unlock()
			proc.Kill() //nolint:errcheck // a process that already ended is the good case
		})
	}
	if t.spec.TTY != nil {
		t.pumps.Add(1)
		go t.pump(t.streams[TTY], proc.ConsoleOut())
	} else {
		t.pumps.Add(2)
		go t.pump(t.streams[Stdout], proc.Stdout())
		go t.pump(t.streams[Stderr], proc.Stderr())
	}
	go t.wait(proc)
	return nil
}

// shellSpec is the command part of a spec, for shellrun.
func (s Spec) shellSpec() shellrun.Spec {
	return shellrun.Spec{
		Shell: s.Shell, Script: s.Command, Dir: s.Dir,
		Env: s.Env, UTF8: s.UTF8, Stdin: s.Stdin,
	}
}

// startOnConsole runs the command attached to a terminal, through the
// same shell invocation shellrun prepares. Without a command, the shell
// itself runs and waits for input: a terminal session as a task.
func startOnConsole(spec Spec) (*winproc.Process, error) {
	var opts winproc.Options
	var err error
	if strings.TrimSpace(spec.Command) == "" {
		if opts, err = shellrun.Interactive(spec.Shell, spec.Env); err != nil {
			return nil, err
		}
	} else if opts, err = shellrun.Prepare(spec.shellSpec()); err != nil {
		return nil, err
	}
	opts.Dir = spec.Dir
	opts.Console = &winproc.ConsoleOptions{Cols: spec.TTY.Cols, Rows: spec.TTY.Rows}
	opts.NoWindow = false // a console child cannot also be started without a console
	opts.Stdin = false
	return winproc.Start(opts)
}

// pump copies a stream of the process into its capture until it ends.
func (t *Task) pump(s *stream, src io.Reader) {
	defer t.pumps.Done()
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			s.write(buf[:n])
		}
		if err != nil {
			return
		}
	}
}

// wait sees the task through to its end: the main process exits, the rest
// of the tree is ended, what is still in the streams is collected, and
// the outcome is recorded.
func (t *Task) wait(proc *winproc.Process) {
	defer t.reg.wg.Done()
	defer t.reg.done(t)

	code, _ := proc.Wait()
	if t.timer != nil {
		t.timer.Stop()
	}
	proc.Kill()      //nolint:errcheck // ends whatever is left, which also releases the streams
	proc.EndOutput() // a terminal gives up its last output only to this
	t.waitPumps(drainGrace)
	proc.Close()

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.status != StatusRunning {
		return
	}
	switch {
	case t.timedOut:
		t.outcome = OutcomeTimeout
	case t.killed:
		t.outcome = OutcomeKilled
	case code == 0:
		t.outcome, t.exitCode = OutcomeSuccess, &code
	default:
		t.outcome, t.exitCode = OutcomeError, &code
	}
	t.finishLocked()
}

// waitPumps waits for the pumps, but not forever: one can be stuck on a
// stream that an escaped process still holds.
func (t *Task) waitPumps(timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		t.pumps.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

// finishWithoutProcess ends a task that never ran.
func (t *Task) finishWithoutProcess(outcome Outcome, msg string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.status == StatusFinished {
		return
	}
	t.outcome, t.errMsg = outcome, msg
	t.finishLocked()
}

// release closes the task's files and drops what it still holds. It is
// called when the task is forgotten, before its files are deleted.
func (t *Task) release() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, s := range t.streams {
		s.release()
	}
}

func (t *Task) finishLocked() {
	t.status = StatusFinished
	t.finishedAt = t.reg.now()
	for _, s := range t.streams {
		s.close()
	}
	close(t.doneCh)
}

// removeFiles deletes the spill files of a task, if it had any.
func (r *Registry) removeFiles(id ID) {
	if r.dir == "" {
		return
	}
	for _, st := range []Stream{Stdout, Stderr, TTY} {
		os.Remove(filepath.Join(r.dir, string(id)+"."+string(st))) //nolint:errcheck // absent is fine
	}
}
