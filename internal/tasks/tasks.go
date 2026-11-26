// Package tasks runs commands on the device as tasks: process trees whose
// output is captured and can be read back by offset, long after the
// session that started them is gone.
//
// A task is finished when its main process exits (docs/spikes.md explains
// why not when its output ends). What it left behind is ended at that
// point; anything meant to outlive a command has to be run as one.
package tasks

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"tailpaw/internal/shellrun"
	"tailpaw/internal/winproc"
)

// ID names a task. It is short, unique within its registry and usable as a
// file name.
type ID string

// Status is where a task is in its life.
type Status string

const (
	StatusQueued   Status = "queued" // waiting for a slot
	StatusRunning  Status = "running"
	StatusFinished Status = "finished"
)

// Outcome is how a finished task ended.
type Outcome string

const (
	OutcomeSuccess    Outcome = "success"     // exit code 0
	OutcomeError      Outcome = "error"       // a non-zero exit code
	OutcomeTimeout    Outcome = "timeout"     // killed at its timeout
	OutcomeKilled     Outcome = "killed"      // killed on request
	OutcomeSpawnError Outcome = "spawn_error" // the process could not be started
)

// Stream is one captured output stream.
type Stream string

const (
	Stdout Stream = "stdout"
	Stderr Stream = "stderr"
	TTY    Stream = "tty" // the whole terminal of a task attached to one
)

// Defaults for a zero Limits field.
const (
	DefaultMaxRunning   = 4
	DefaultTimeout      = time.Hour
	DefaultMaxTimeout   = 7 * 24 * time.Hour
	DefaultRingBytes    = 1 << 20
	DefaultSpillBytes   = 64 << 20
	DefaultKeepFinished = 100
	DefaultKeepFor      = 24 * time.Hour

	// drainGrace is how long output is still collected after the main
	// process has exited and the rest of the tree was killed. A process
	// that moved to its own session escapes the kill and may hold the
	// streams; the task must not wait for it forever.
	drainGrace = 2 * time.Second
)

var (
	ErrNotFound       = errors.New("tasks: task not found")
	ErrRunning        = errors.New("tasks: task is still running")
	ErrClosed         = errors.New("tasks: stdin is closed")
	ErrStdinNotOpen   = errors.New("tasks: the task was not started with stdin open")
	ErrNotStarted     = errors.New("tasks: the task is queued, not started yet")
	ErrNotTTY         = errors.New("tasks: the task has no terminal")
	ErrRegistryClosed = errors.New("tasks: registry is closed")
)

// Limits bound a registry.
type Limits struct {
	MaxRunning     int           // tasks running at once; 0 → 4
	DefaultTimeout time.Duration // for a Spec without one; 0 → 1h
	MaxTimeout     time.Duration // a longer Spec.Timeout is capped; 0 → 7d
	RingBytes      int64         // kept in memory per stream; 0 → 1 MiB
	SpillBytes     int64         // written to disk per stream; 0 → 64 MiB, negative → none
	KeepFinished   int           // finished tasks kept; 0 → 100
	KeepFor        time.Duration // finished tasks kept at most this long; 0 → 24h
}

func (l Limits) withDefaults() Limits {
	if l.MaxRunning <= 0 {
		l.MaxRunning = DefaultMaxRunning
	}
	if l.DefaultTimeout <= 0 {
		l.DefaultTimeout = DefaultTimeout
	}
	if l.MaxTimeout <= 0 {
		l.MaxTimeout = DefaultMaxTimeout
	}
	if l.RingBytes <= 0 {
		l.RingBytes = DefaultRingBytes
	}
	if l.SpillBytes == 0 {
		l.SpillBytes = DefaultSpillBytes
	}
	if l.KeepFinished <= 0 {
		l.KeepFinished = DefaultKeepFinished
	}
	if l.KeepFor <= 0 {
		l.KeepFor = DefaultKeepFor
	}
	return l
}

// TTYOptions describe the terminal a task is attached to.
type TTYOptions struct {
	Cols, Rows int // values below 1 mean 80 and 24
}

func (o TTYOptions) size() (int, int) {
	cols, rows := o.Cols, o.Rows
	if cols < 1 {
		cols = 80
	}
	if rows < 1 {
		rows = 24
	}
	return cols, rows
}

// Spec describes a task to run.
type Spec struct {
	Command string         // command line, interpreted by Shell
	Shell   shellrun.Shell // "" → shellrun.Default()
	Dir     string
	Env     []string // KEY=value lines
	UTF8    bool     // see shellrun.Spec.UTF8
	// Stdin keeps the task's stdin open for WriteInput. Without it the
	// task reads EOF.
	Stdin bool
	// TTY attaches the task to a terminal. Its output then arrives on
	// the "tty" stream only, and input goes through the terminal too.
	TTY     *TTYOptions
	Timeout time.Duration // 0 → Limits.DefaultTimeout; capped at Limits.MaxTimeout
}

// Info is a snapshot of a task, safe to send over the wire.
type Info struct {
	ID          ID        `json:"id"`
	Status      Status    `json:"status"`
	Outcome     Outcome   `json:"outcome,omitempty"`
	ExitCode    *int      `json:"exit_code,omitempty"` // nil while running, and after a timeout or a kill
	Command     string    `json:"command"`
	Shell       string    `json:"shell"`
	Dir         string    `json:"dir,omitempty"`
	StartedAt   time.Time `json:"started_at"`
	FinishedAt  time.Time `json:"finished_at,omitempty"`
	TimedOut    bool      `json:"timed_out,omitempty"`
	TTY         bool      `json:"tty,omitempty"`
	StdoutBytes int64     `json:"stdout_bytes"`
	StderrBytes int64     `json:"stderr_bytes"`
	Error       string    `json:"error,omitempty"`
}

// Chunk is a piece of one stream. Offsets are absolute byte positions in
// the whole stream.
type Chunk struct {
	Data  []byte // raw bytes covering [Start, Next)
	Start int64  // absolute offset of Data[0]
	Next  int64  // absolute offset just past Data
	Reset bool   // Start is later than the offset asked for: older bytes had been discarded, resume from Start
	EOF   bool   // the stream is complete and Next is its final length
}

// Registry holds the tasks of one agent.
type Registry struct {
	mu      sync.Mutex
	dir     string
	lim     Limits
	tasks   map[ID]*Task
	order   []ID // creation order
	queue   []*Task
	running int
	closed  bool
	wg      sync.WaitGroup
	now     func() time.Time

	// Degraded is told of a task whose process could not be put in the
	// job that ends a whole tree with it: ending that task reaches the main
	// process alone, and not what it started. The agent has it put on the
	// audit trail. It is called once, as the task starts. Nil is not told.
	Degraded func(*Task)
}

// NewRegistry creates a registry. Spill files live in dir, which is
// created when needed; an empty dir keeps everything in memory and
// disables spilling.
func NewRegistry(dir string, lim Limits) (*Registry, error) {
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("tasks: spill directory: %w", err)
		}
	}
	return &Registry{dir: dir, lim: lim.withDefaults(), tasks: map[ID]*Task{}, now: time.Now}, nil
}

// Limits returns the limits in force, defaults filled in.
func (r *Registry) Limits() Limits { return r.lim }

// Start runs spec at once, or queues it when MaxRunning tasks are already
// running. It fails only for an invalid spec or a process that cannot be
// started; a queued task that later fails to start ends with Outcome
// spawn_error instead.
func (r *Registry) Start(spec Spec) (*Task, error) {
	if strings.TrimSpace(spec.Command) == "" && spec.TTY == nil {
		// A command has to be a command. A task on a terminal may have
		// none: the shell itself then waits for input.
		return nil, errors.New("tasks: the command is empty")
	}
	if err := shellrun.ValidateEnv(spec.Env); err != nil {
		return nil, err
	}
	if spec.TTY != nil && (spec.Stdin) {
		return nil, errors.New("tasks: a task on a terminal takes its input through the terminal, not through Stdin")
	}
	if spec.TTY != nil && !winproc.ConsoleSupported() {
		return nil, errors.New("tasks: terminals are not supported on this platform")
	}
	spec.Env = append([]string(nil), spec.Env...)
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = r.lim.DefaultTimeout
	}
	if timeout > r.lim.MaxTimeout {
		timeout = r.lim.MaxTimeout
	}
	t := newTask(spec, timeout, r)

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		t.release()
		r.removeFiles(t.id)
		return nil, ErrRegistryClosed
	}
	r.tasks[t.id] = t
	r.order = append(r.order, t.id)
	if r.running >= r.lim.MaxRunning {
		t.setStatus(StatusQueued)
		r.queue = append(r.queue, t)
		r.mu.Unlock()
		return t, nil
	}
	r.running++
	r.wg.Add(1)
	r.mu.Unlock()

	if err := t.launch(); err != nil {
		t.finishWithoutProcess(OutcomeSpawnError, "cannot start: "+err.Error())
		r.wg.Done() // nothing will run wait() for this task
		r.done(t)
		r.forget(t.id)
		return nil, fmt.Errorf("tasks: cannot start the command: %w", err)
	}
	return t, nil
}

// Get returns the task with this id.
func (r *Registry) Get(id ID) (*Task, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tasks[id]
	return t, ok
}

// List returns the tasks, newest first.
func (r *Registry) List() []Info {
	r.mu.Lock()
	ids := append([]ID(nil), r.order...)
	gone := r.evictLocked(r.now())
	out := make([]Info, 0, len(ids))
	for i := len(ids) - 1; i >= 0; i-- {
		if t, ok := r.tasks[ids[i]]; ok {
			out = append(out, t.Info())
		}
	}
	r.mu.Unlock()
	for _, t := range gone {
		r.release(t)
	}
	return out
}

// Remove forgets a finished task and deletes its spill files.
func (r *Registry) Remove(id ID) error {
	r.mu.Lock()
	t, ok := r.tasks[id]
	r.mu.Unlock()
	if !ok {
		return ErrNotFound
	}
	if t.Status() != StatusFinished {
		return ErrRunning
	}
	r.forget(id)
	return nil
}

// Close kills every task, waits for each to finish and deletes the spill
// files. The registry cannot be used afterwards.
func (r *Registry) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	tasks := make([]*Task, 0, len(r.tasks))
	for _, t := range r.tasks {
		tasks = append(tasks, t)
	}
	r.mu.Unlock()
	for _, t := range tasks {
		t.Kill() //nolint:errcheck // it is finished or dying either way
	}
	r.wg.Wait()
	for _, t := range tasks {
		r.release(t)
	}
	r.mu.Lock()
	r.tasks, r.order, r.queue = map[ID]*Task{}, nil, nil
	r.mu.Unlock()
	return nil
}

// done accounts for a task that has stopped running and starts whatever
// was queued behind it.
func (r *Registry) done(t *Task) {
	r.mu.Lock()
	r.running--
	var gone []*Task
	for !r.closed && r.running < r.lim.MaxRunning && len(r.queue) > 0 {
		next := r.queue[0]
		r.queue = r.queue[1:]
		if next.Status() != StatusQueued {
			continue // killed while it waited
		}
		r.running++
		r.wg.Add(1)
		go func() {
			if err := next.launch(); err != nil {
				next.finishWithoutProcess(OutcomeSpawnError, "cannot start: "+err.Error())
				r.wg.Done() // nothing will run wait() for this task
				r.done(next)
			}
		}()
	}
	if !r.closed {
		gone = r.evictLocked(r.now())
	}
	r.mu.Unlock()
	for _, t := range gone {
		r.release(t)
	}
}

// forget removes a task from the registry and deletes its files.
func (r *Registry) forget(id ID) {
	r.mu.Lock()
	t, ok := r.tasks[id]
	if ok {
		delete(r.tasks, id)
		for i, x := range r.order {
			if x == id {
				r.order = append(r.order[:i:i], r.order[i+1:]...)
				break
			}
		}
	}
	r.mu.Unlock()
	if ok {
		r.release(t)
	}
}

// release closes a forgotten task's files and deletes them.
func (r *Registry) release(t *Task) {
	t.release()
	r.removeFiles(t.id)
}

// evictLocked drops finished tasks past the retention limits and returns
// them, for the caller to release once the lock is off. r.mu is held.
func (r *Registry) evictLocked(now time.Time) []*Task {
	var finished []*Task
	for _, id := range r.order {
		if t, ok := r.tasks[id]; ok && t.Status() == StatusFinished {
			finished = append(finished, t)
		}
	}
	// Creation order is only roughly finish order.
	for i := 1; i < len(finished); i++ {
		for j := i; j > 0 && finished[j].doneAt().Before(finished[j-1].doneAt()); j-- {
			finished[j], finished[j-1] = finished[j-1], finished[j]
		}
	}
	var gone []*Task
	for _, t := range finished {
		if now.Sub(t.doneAt()) > r.lim.KeepFor {
			gone = append(gone, t)
		}
	}
	remaining := len(finished) - len(gone)
	for _, t := range finished {
		if remaining <= r.lim.KeepFinished {
			break
		}
		if containsTask(gone, t) {
			continue
		}
		gone = append(gone, t)
		remaining--
	}
	for _, t := range gone {
		delete(r.tasks, t.id)
		for i, x := range r.order {
			if x == t.id {
				r.order = append(r.order[:i:i], r.order[i+1:]...)
				break
			}
		}
	}
	return gone
}

func containsTask(ts []*Task, t *Task) bool {
	for _, x := range ts {
		if x == t {
			return true
		}
	}
	return false
}
