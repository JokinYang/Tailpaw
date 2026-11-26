package tasks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"tailpaw/internal/shellrun"
	_ "tailpaw/internal/testenv" // the shells tests start leave the user's own alone
	"tailpaw/internal/winproc"
)

// cmdSpec is a Spec that runs a cmd.exe command line on Windows and a POSIX
// one elsewhere. cmd.exe starts in a few tens of milliseconds; the
// PowerShell default has tests of its own.
func cmdSpec(windows, unix string) Spec {
	if runtime.GOOS == "windows" {
		return Spec{Shell: shellrun.CMD, Command: windows}
	}
	return Spec{Command: unix}
}

// psSpec is a Spec running a PowerShell command line on Windows and a POSIX
// one elsewhere.
func psSpec(windows, unix string) Spec {
	if runtime.GOOS == "windows" {
		return Spec{Shell: shellrun.PowerShell, Command: windows}
	}
	return Spec{Command: unix}
}

// sleepSpec sleeps for at least d.
func sleepSpec(d time.Duration) Spec {
	seconds := int64((d + time.Second - 1) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	return cmdSpec(
		fmt.Sprintf(`powershell -NoProfile -Command Start-Sleep -Seconds %d`, seconds),
		fmt.Sprintf("sleep %d", seconds),
	)
}

func testLimits() Limits {
	return Limits{
		MaxRunning:     2,
		DefaultTimeout: time.Minute,
		RingBytes:      1 << 10,
		SpillBytes:     1 << 20,
		KeepFinished:   3,
		KeepFor:        time.Hour,
	}
}

func newRegistry(t *testing.T, dir string, lim Limits) *Registry {
	t.Helper()
	r, err := NewRegistry(dir, lim)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	t.Cleanup(func() { r.Close() }) //nolint:errcheck
	return r
}

func start(t *testing.T, r *Registry, spec Spec) *Task {
	t.Helper()
	task, err := r.Start(spec)
	if err != nil {
		t.Fatalf("Start(%q): %v", spec.Command, err)
	}
	return task
}

func finished(t *testing.T, task *Task) Info {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	info, err := task.WaitFinished(ctx)
	if err != nil {
		t.Fatalf("task %s did not finish: %v", task.ID(), err)
	}
	return info
}

// readAll reads a whole stream the way a client does, long-polling chunk
// by chunk, and checks that the offsets join up.
func readAll(t *testing.T, task *Task, st Stream) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var out []byte
	off := int64(0)
	for {
		c, err := task.WaitOutput(ctx, st, off)
		if err != nil {
			t.Fatalf("WaitOutput at %d: %v", off, err)
		}
		if c.Start != off {
			t.Fatalf("chunk starts at %d, asked for %d (Reset=%v)", c.Start, off, c.Reset)
		}
		out = append(out, c.Data...)
		off = c.Next
		if c.EOF {
			return out
		}
	}
}

// firstLine reads a task's stdout until its first non-empty line shows up.
func firstLine(t *testing.T, task *Task) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var buf []byte
	off := int64(0)
	for {
		c, err := task.WaitOutput(ctx, Stdout, off)
		if err != nil {
			t.Fatalf("waiting for the first line: %v (got %q)", err, buf)
		}
		buf = append(buf, c.Data...)
		off = c.Next
		if line, _, _ := strings.Cut(string(buf), "\n"); strings.TrimSpace(line) != "" {
			return line
		}
	}
}

func norm(b []byte) string { return strings.ReplaceAll(strings.TrimSpace(string(b)), "\r\n", "\n") }

func TestExitCodeAndStreams(t *testing.T) {
	r := newRegistry(t, t.TempDir(), testLimits())

	okTask := start(t, r, cmdSpec(`echo out-line& echo err-line 1>&2`, "echo out-line; echo err-line 1>&2"))
	ok := finished(t, okTask)
	if ok.Outcome != OutcomeSuccess || ok.ExitCode == nil || *ok.ExitCode != 0 {
		t.Errorf("successful task = %+v", ok)
	}
	if got, want := norm(readAll(t, okTask, Stdout)), "out-line"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
	if got, want := norm(readAll(t, okTask, Stderr)), "err-line"; got != want {
		t.Errorf("stderr = %q, want %q", got, want)
	}
	rawOut, rawErr := readAll(t, okTask, Stdout), readAll(t, okTask, Stderr)
	if info := okTask.Info(); info.StdoutBytes != int64(len(rawOut)) || info.StderrBytes != int64(len(rawErr)) || info.Shell == "" {
		t.Errorf("Info = stdout %d bytes, stderr %d bytes, shell %q; want %d, %d and a shell name",
			info.StdoutBytes, info.StderrBytes, info.Shell, len(rawOut), len(rawErr))
	}
	if len(rawOut) == 0 || len(rawErr) == 0 {
		t.Fatalf("streams came back empty: stdout %q, stderr %q", rawOut, rawErr)
	}

	fail := finished(t, start(t, r, cmdSpec(`echo oops 1>&2& exit 3`, "echo oops 1>&2; exit 3")))
	if fail.Outcome != OutcomeError || fail.ExitCode == nil || *fail.ExitCode != 3 {
		t.Errorf("failing task = %+v", fail)
	}

	// Specs that cannot run are refused on the spot.
	for name, spec := range map[string]Spec{
		"empty command": {Command: "   "},
		"bad env":       {Command: "echo x", Env: []string{"=C:=C:\\"}},
		"unknown shell": {Command: "echo x", Shell: "csh"},
		"stdin and tty": {Command: "echo x", Stdin: true, TTY: &TTYOptions{}},
	} {
		if _, err := r.Start(spec); err == nil {
			t.Errorf("%s: Start succeeded", name)
		}
	}
	if n := len(r.List()); n != 2 {
		t.Errorf("after two tasks and four refusals List holds %d tasks, want 2", n)
	}
}

func TestLargeOutputIsByteExact(t *testing.T) {
	r := newRegistry(t, t.TempDir(), testLimits())
	const big = 200000
	task := start(t, r, psSpec(
		"[Console]::Out.Write('x' * 200000); [Console]::Out.Write('y' * 50)",
		`head -c 200000 /dev/zero | tr '\0' x; printf 'y%.0s' $(seq 50)`))
	finished(t, task)
	want := bytes.Repeat([]byte("x"), big)
	want = append(want, bytes.Repeat([]byte("y"), 50)...)
	if got := readAll(t, task, Stdout); !bytes.Equal(got, want) {
		t.Errorf("read back %d bytes, want %d byte-exact ones", len(got), len(want))
	}
	// Plain Read in fixed-size pieces joins up too.
	var joined []byte
	for off := int64(0); ; {
		c := task.Read(Stdout, off, 7001)
		if c.Start != off || len(c.Data) == 0 {
			t.Fatalf("Read at %d = %+v", off, c)
		}
		joined = append(joined, c.Data...)
		off = c.Next
		if c.EOF {
			break
		}
	}
	if !bytes.Equal(joined, want) {
		t.Error("Read in pieces lost or corrupted data")
	}
	// Past the end there is nothing left.
	if c := task.Read(Stdout, int64(len(want))+10, 0); len(c.Data) != 0 || !c.EOF || c.Next != int64(len(want)) {
		t.Errorf("reading past the end = %+v", c)
	}
}

func TestRingTruncationReportsReset(t *testing.T) {
	// Memory only: what the ring lets go of is gone for good.
	r := newRegistry(t, "", Limits{RingBytes: 1 << 10, SpillBytes: -1, KeepFinished: 2})
	want := bytes.Repeat([]byte("z"), 50000)
	task := start(t, r, psSpec("[Console]::Out.Write('z' * 50000)", `head -c 50000 /dev/zero | tr '\0' z`))
	finished(t, task)
	c := task.Read(Stdout, 0, 0)
	if !c.Reset || c.Start <= 0 || c.Next != int64(len(want)) {
		t.Fatalf("reading from 0 after truncation = Start %d Next %d Reset %v", c.Start, c.Next, c.Reset)
	}
	if !bytes.Equal(c.Data, want[c.Start:]) {
		t.Error("the retained tail does not match the output")
	}
	if c := task.Read(Stdout, c.Start-1, 0); !c.Reset || c.Start <= 0 {
		t.Errorf("asking for a discarded offset = %+v, want Reset", c)
	}
	if info := task.Info(); info.StdoutBytes != int64(len(want)) {
		t.Errorf("StdoutBytes = %d, want %d: offsets must keep counting past the ring", info.StdoutBytes, len(want))
	}
}

func TestSpillFileServesWhatTheRingForgot(t *testing.T) {
	dir := t.TempDir()
	r := newRegistry(t, dir, testLimits()) // 1 KiB ring, 1 MiB spill
	want := bytes.Repeat([]byte("q"), 50000)
	task := start(t, r, psSpec("[Console]::Out.Write('q' * 50000)", `head -c 50000 /dev/zero | tr '\0' q`))
	finished(t, task)
	if c := task.Read(Stdout, 0, 0); c.Reset {
		t.Fatalf("offset 0 was discarded although the output was spilled to disk: %+v", c)
	}
	if got := readAll(t, task, Stdout); !bytes.Equal(got, want) {
		t.Errorf("read back %d bytes from ring and file, want the whole output", len(got))
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 { // stdout and stderr
		t.Errorf("spill directory holds %d files, want 2", len(entries))
	}
	// A finished task can be removed, and its files go with it.
	if err := r.Remove(task.ID()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("spill files outlived the task: %d left", len(entries))
	}
}

func TestWaitOutputLongPolls(t *testing.T) {
	r := newRegistry(t, t.TempDir(), testLimits())
	task := start(t, r, psSpec("Write-Output a; Start-Sleep -Milliseconds 800; Write-Output b", "echo a; sleep 0.8; echo b"))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// The first line may arrive in pieces, the line ending on its own; what
	// is waited for is the whole line, so that the idle wait that follows
	// starts when nothing more is due for a while.
	var got []byte
	off := int64(0)
	for !bytes.ContainsRune(got, '\n') {
		c, err := task.WaitOutput(ctx, Stdout, off)
		if err != nil || c.EOF {
			t.Fatalf("waiting for the first line: %+v, %v (got %q)", c, err, got)
		}
		got = append(got, c.Data...)
		off = c.Next
	}
	if norm(got) != "a" {
		t.Fatalf("first line = %q, want a", got)
	}
	// Nothing arrives for a while: the wait ends with the context.
	short, cancelShort := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancelShort()
	c, err := task.WaitOutput(short, Stdout, off)
	if !errors.Is(err, context.DeadlineExceeded) || len(c.Data) != 0 || c.Next <= 0 {
		t.Fatalf("idle wait = %+v, %v; want an empty chunk and the deadline error", c, err)
	}
	// "b" and its line ending may arrive in separate pieces; what matters
	// is that the rest arrives, and that waiting after the end returns at
	// once with EOF.
	off, rest := c.Next, []byte{}
	for {
		c, err = task.WaitOutput(ctx, Stdout, off)
		if err != nil || c.Start != off {
			t.Fatalf("waiting for the rest: %+v, %v", c, err)
		}
		rest = append(rest, c.Data...)
		off = c.Next
		if c.EOF {
			break
		}
	}
	if norm(rest) != "b" {
		t.Fatalf("the rest of the output = %q, want %q", rest, "b")
	}
	if c, err := task.WaitOutput(ctx, Stdout, off); err != nil || !c.EOF || len(c.Data) != 0 {
		t.Fatalf("wait after the end = %+v, %v", c, err)
	}
	finished(t, task)
	// A stream the task does not have is simply at its end.
	if c, err := task.WaitOutput(ctx, TTY, 5); err != nil || !c.EOF || c.Next != 5 {
		t.Errorf("waiting on a missing stream = %+v, %v", c, err)
	}
}

func TestKillEndsTheWholeTree(t *testing.T) {
	r := newRegistry(t, t.TempDir(), testLimits())
	task := start(t, r, Spec{Shell: treeShell, Command: treeScript})
	pid, err := atoiPID(firstLine(t, task))
	if err != nil {
		t.Fatalf("the command did not report a process ID: %v", err)
	}
	if !processAlive(pid) {
		t.Fatalf("grandchild %d is not running", pid)
	}
	if err := task.Kill(); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	info := finished(t, task)
	if info.Outcome != OutcomeKilled || info.ExitCode != nil || info.TimedOut {
		t.Errorf("killed task = %+v", info)
	}
	if err := task.Kill(); err != nil {
		t.Errorf("second Kill: %v", err)
	}
	if !waitGone(pid, 15*time.Second) {
		t.Errorf("grandchild %d survived Kill", pid)
	}
}

func TestTimeoutKillsTheTask(t *testing.T) {
	r := newRegistry(t, t.TempDir(), testLimits())
	started := time.Now()
	short := sleepSpec(20 * time.Second)
	short.Timeout = 300 * time.Millisecond
	task := start(t, r, short)
	info := finished(t, task)
	if info.Outcome != OutcomeTimeout || !info.TimedOut || info.ExitCode != nil {
		t.Errorf("timed-out task = %+v", info)
	}
	if took := time.Since(started); took > 8*time.Second {
		t.Errorf("the timeout took %v to take effect", took)
	}
	// A timeout past the registry's limit is capped at the limit.
	lim := testLimits()
	lim.MaxTimeout = 250 * time.Millisecond
	capped := newRegistry(t, t.TempDir(), lim)
	long := sleepSpec(20 * time.Second)
	long.Timeout = time.Hour
	started = time.Now()
	info = finished(t, start(t, capped, long))
	if info.Outcome != OutcomeTimeout || time.Since(started) > 8*time.Second {
		t.Errorf("an over-long timeout was not capped: %+v after %v", info, time.Since(started))
	}
}

func TestQueueRunsInArrivalOrder(t *testing.T) {
	r := newRegistry(t, t.TempDir(), Limits{MaxRunning: 1, DefaultTimeout: time.Minute, SpillBytes: -1, KeepFinished: 10})
	first := start(t, r, sleepSpec(time.Second))
	second := start(t, r, cmdSpec("echo second", "echo second"))
	third := start(t, r, cmdSpec("echo third", "echo third"))
	if st := second.Status(); st != StatusQueued || third.Status() != StatusQueued {
		t.Fatalf("with one slot taken, later tasks are %s and %s; want queued", second.Status(), third.Status())
	}
	a := finished(t, second)
	b := finished(t, third)
	z := finished(t, first)
	if a.StartedAt.Before(z.FinishedAt) || b.StartedAt.Before(a.FinishedAt) {
		t.Errorf("tasks did not run one after another in arrival order:\nfirst  %+v\nsecond %+v\nthird  %+v", z, a, b)
	}
	if norm(readAll(t, second, Stdout)) != "second" || norm(readAll(t, third, Stdout)) != "third" {
		t.Error("the queued tasks did not produce their output")
	}
}

func TestKillWhileQueued(t *testing.T) {
	r := newRegistry(t, t.TempDir(), Limits{MaxRunning: 1, DefaultTimeout: time.Minute, SpillBytes: -1, KeepFinished: 10})
	runner := start(t, r, sleepSpec(time.Second))
	queued := start(t, r, cmdSpec("echo never", "echo never"))
	if err := queued.Kill(); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	info := finished(t, queued)
	if info.Outcome != OutcomeKilled || !info.StartedAt.IsZero() {
		t.Errorf("a queued task that was killed = %+v; want killed without ever starting", info)
	}
	if c := queued.Read(Stdout, 0, 0); !c.EOF {
		t.Errorf("a killed queued task's stream is not at its end: %+v", c)
	}
	if z := finished(t, runner); z.Outcome != OutcomeSuccess {
		t.Errorf("the running task was disturbed: %+v", z)
	}
	if n := len(r.List()); n != 2 {
		t.Errorf("List = %d tasks, want 2", n)
	}
}

func TestQueuedTaskThatCannotStart(t *testing.T) {
	r := newRegistry(t, t.TempDir(), Limits{MaxRunning: 1, DefaultTimeout: time.Minute, SpillBytes: -1, KeepFinished: 10})
	start(t, r, sleepSpec(time.Second))
	queued := start(t, r, Spec{Command: "echo x", Shell: "no-such-shell"})
	info := finished(t, queued)
	if info.Outcome != OutcomeSpawnError || !strings.Contains(info.Error, "cannot start") || info.ExitCode != nil {
		t.Errorf("a queued task that could not start = %+v", info)
	}
}

func TestRetention(t *testing.T) {
	r := newRegistry(t, t.TempDir(), Limits{SpillBytes: -1, KeepFinished: 3, KeepFor: time.Hour})
	var clockMu sync.Mutex
	now := time.Date(2026, 11, 25, 1, 0, 0, 0, time.UTC)
	setNow := func(t time.Time) { clockMu.Lock(); now = t; clockMu.Unlock() }
	// Tasks read the clock from their own goroutines, hence the lock.
	r.now = func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return now }
	var ids []ID
	for range 5 {
		info := finished(t, start(t, r, cmdSpec("echo done", "echo done")))
		ids = append(ids, info.ID)
		setNow(now.Add(time.Second))
	}
	list := r.List()
	if len(list) != 3 {
		t.Fatalf("List holds %d finished tasks, want the last 3", len(list))
	}
	for i, info := range list {
		if want := ids[len(ids)-1-i]; info.ID != want {
			t.Errorf("List[%d] = %s, want %s (newest first)", i, info.ID, want)
		}
	}
	// Old tasks go by age as well.
	setNow(now.Add(2 * time.Hour))
	if list := r.List(); len(list) != 0 {
		t.Errorf("after the retention period List holds %d tasks, want 0", len(list))
	}
	if _, ok := r.Get(ids[4]); ok {
		t.Error("an evicted task is still found")
	}
}

func TestRemoveAndClose(t *testing.T) {
	r := newRegistry(t, t.TempDir(), testLimits())
	running := start(t, r, sleepSpec(3*time.Second))
	if err := r.Remove(running.ID()); !errors.Is(err, ErrRunning) {
		t.Errorf("removing a running task = %v, want ErrRunning", err)
	}
	if err := r.Remove("nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing an unknown task = %v, want ErrNotFound", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	info := finished(t, running)
	if info.Outcome != OutcomeKilled {
		t.Errorf("a task killed by Close = %+v", info)
	}
	if _, ok := r.Get(running.ID()); ok {
		t.Error("tasks survived Close")
	}
	if _, err := r.Start(Spec{Command: "echo x"}); !errors.Is(err, ErrRegistryClosed) {
		t.Errorf("starting on a closed registry = %v, want ErrRegistryClosed", err)
	}
	if err := r.Close(); err != nil {
		t.Errorf("closing twice: %v", err)
	}
}

// TestDegradedTreeIsToldOf: a process that could not be put in the job
// cannot be brought about at will, so what is tested is that when it is,
// the registry says so, once, as the task starts and while there is time
// to act on it. Before, the fact reached nobody: ending such a task leaves
// whatever it started, and nothing said so.
func TestDegradedTreeIsToldOf(t *testing.T) {
	r := newRegistry(t, t.TempDir(), testLimits())
	var told []*Task
	r.Degraded = func(task *Task) { told = append(told, task) }
	keep := wholeTree
	defer func() { wholeTree = keep }()
	for _, inJob := range []bool{true, false} {
		wholeTree = func(*winproc.Process) bool { return inJob }
		before := len(told)
		task := start(t, r, cmdSpec("echo nothing-of-this", "echo nothing-of-this"))
		finished(t, task)
		if inJob && len(told) != before || !inJob && (len(told) != before+1 || told[len(told)-1] != task) {
			t.Errorf("in the job %v: told of %d task(s)", inJob, len(told)-before)
		}
	}
	// And nothing comes of it when nobody is listening.
	wholeTree = func(*winproc.Process) bool { return false }
	freshDir := t.TempDir()
	fresh, err := NewRegistry(freshDir, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fresh.Close() }) //nolint:errcheck // before its directory goes, which is also a cleanup
	finished(t, start(t, fresh, cmdSpec("echo unwatched", "echo unwatched")))
}

func TestStdin(t *testing.T) {
	r := newRegistry(t, t.TempDir(), testLimits())
	echoer := cmdSpec(`findstr /n "^"`, "cat")
	echoer.Stdin = true
	task := start(t, r, echoer)
	if n, err := task.WriteInput([]byte("alpha\nbeta\n")); err != nil || n != 11 {
		t.Fatalf("WriteInput = %d, %v", n, err)
	}
	if err := task.CloseInput(); err != nil {
		t.Fatalf("CloseInput: %v", err)
	}
	if _, err := task.WriteInput([]byte("late\n")); !errors.Is(err, ErrClosed) {
		t.Errorf("writing after EOF = %v, want ErrClosed", err)
	}
	info := finished(t, task)
	if info.Outcome != OutcomeSuccess {
		t.Errorf("task = %+v", info)
	}
	if got := norm(readAll(t, task, Stdout)); !strings.Contains(got, "alpha") || !strings.Contains(got, "beta") {
		t.Errorf("stdout = %q, want the echoed lines", got)
	}

	// Without Stdin the task reads EOF, and input is refused.
	closedTask := start(t, r, cmdSpec(`findstr /n "^" & echo done`, "cat; echo done"))
	if _, err := closedTask.WriteInput([]byte("x")); !errors.Is(err, ErrStdinNotOpen) {
		t.Errorf("writing to a task without stdin = %v, want ErrStdinNotOpen", err)
	}
	if got := norm(readAll(t, closedTask, Stdout)); !strings.HasSuffix(got, "done") {
		t.Errorf("a task without stdin did not see EOF: %q", got)
	}
	if err := closedTask.Resize(80, 24); !errors.Is(err, ErrNotTTY) {
		t.Errorf("resizing a task without a terminal = %v, want ErrNotTTY", err)
	}
}

// TestClosingTheInput is CloseInput asked for what is so already, and
// asked before there was anything to close. What is asked for is a state,
// the input at its end, so neither is wrong: a task fed its last line and
// closed in one call often reads that line and ends in the moment between
// the two, and that was an error. A task still queued has no stdin yet,
// and gets EOF the moment it starts.
func TestClosingTheInput(t *testing.T) {
	r := newRegistry(t, t.TempDir(), Limits{MaxRunning: 1, DefaultTimeout: time.Minute, SpillBytes: -1, KeepFinished: 10})
	reader := cmdSpec(`findstr /n "^"`, "cat")
	reader.Stdin = true

	// A task that ended without reading its input to the end.
	echo := cmdSpec("echo done", "echo done")
	echo.Stdin = true
	ended := start(t, r, echo)
	finished(t, ended)
	if err := ended.CloseInput(); err != nil {
		t.Errorf("closing the stdin of a task that finished = %v, want nothing wrong", err)
	}
	// Its input is still not one to write to.
	if _, err := ended.WriteInput([]byte("late\n")); !errors.Is(err, ErrClosed) {
		t.Errorf("writing to a task that finished = %v, want ErrClosed", err)
	}

	// Closed already: closing again is nothing, and was an error.
	cat := start(t, r, reader)
	if _, err := cat.WriteInput([]byte("line\n")); err != nil {
		t.Fatalf("WriteInput: %v", err)
	}
	if err := cat.CloseInput(); err != nil {
		t.Fatalf("CloseInput: %v", err)
	}
	if err := cat.CloseInput(); err != nil {
		t.Errorf("closing the stdin again = %v, want nothing wrong", err)
	}
	if info := finished(t, cat); info.Outcome != OutcomeSuccess {
		t.Errorf("the task = %+v", info)
	}

	// Queued behind a running task: nothing to write to yet, and EOF
	// comes with the start.
	start(t, r, sleepSpec(2*time.Second))
	queued := start(t, r, reader)
	if queued.Status() != StatusQueued {
		t.Fatalf("with the only slot taken, the task is %s, want queued", queued.Status())
	}
	if _, err := queued.WriteInput([]byte("early\n")); !errors.Is(err, ErrNotStarted) {
		t.Errorf("writing to a queued task = %v, want ErrNotStarted", err)
	}
	if err := queued.CloseInput(); err != nil {
		t.Fatalf("closing the stdin of a queued task = %v", err)
	}
	// It ends by itself once it starts, with nothing read: the stdin was
	// at EOF from its first read on, not left open for good.
	finished(t, queued)
	if got := norm(readAll(t, queued, Stdout)); got != "" {
		t.Errorf("a queued task whose stdin was closed read %q, want nothing", got)
	}
}

func TestListIsNewestFirst(t *testing.T) {
	r := newRegistry(t, t.TempDir(), Limits{SpillBytes: -1, KeepFinished: 10})
	var newest ID
	for range 3 {
		info := finished(t, start(t, r, cmdSpec("echo x", "echo x")))
		newest = info.ID
	}
	list := r.List()
	if len(list) != 3 || list[0].ID != newest {
		t.Errorf("List = %d tasks with %s first, want 3 with %s first", len(list), list[0].ID, newest)
	}
	if list[0].Status != StatusFinished || list[0].Outcome != OutcomeSuccess {
		t.Errorf("Info = %+v", list[0])
	}
}
