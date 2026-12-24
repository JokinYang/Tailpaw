//go:build !windows

package winproc

import (
	"bytes"
	"errors"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The tests in this file drive the pseudo-terminal. They reuse the process
// group helpers of proc_unix_test.go, which is why they are Linux-only too.

// console returns the console streams of a console child, as the *os.File
// they have to be for deadlines.
func console(t *testing.T, p *Process) (in, out *os.File) {
	t.Helper()
	if p.Stdin() != nil || p.Stdout() != nil || p.Stderr() != nil {
		t.Fatalf("a console child must have console streams, not pipes")
	}
	in, ok := p.ConsoleIn().(*os.File)
	if !ok {
		t.Fatalf("ConsoleIn is %T, want *os.File", p.ConsoleIn())
	}
	out, ok = p.ConsoleOut().(*os.File)
	if !ok {
		t.Fatalf("ConsoleOut is %T, want *os.File for deadlines", p.ConsoleOut())
	}
	if !p.WholeTree() {
		t.Errorf("a console child is not accounted for as a whole tree")
	}
	return in, out
}

// readUntil reads the console until marker shows up, or the overall timeout
// passes. The single reads are bounded by deadlines, since the terminal
// delivers its output when it pleases.
func readUntil(t *testing.T, out *os.File, marker string, timeout time.Duration) []byte {
	t.Helper()
	var buf bytes.Buffer
	deadline := time.Now().Add(timeout)
	for !bytes.Contains(buf.Bytes(), []byte(marker)) {
		if time.Now().After(deadline) {
			t.Fatalf("no %q in the console output; got %q", marker, buf.String())
		}
		out.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck // a deadline that cannot be set shows in the read
		chunk := make([]byte, 4096)
		n, err := out.Read(chunk)
		buf.Write(chunk[:n])
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil {
			t.Fatalf("reading the console output before %q: %v; got %q", marker, err, buf.String())
		}
	}
	return buf.Bytes()
}

// readToEnd reads the console until it reports the end, which a terminal does
// with an error rather than with EOF.
func readToEnd(t *testing.T, out *os.File, timeout time.Duration) ([]byte, error) {
	t.Helper()
	var buf bytes.Buffer
	deadline := time.Now().Add(timeout)
	for {
		if time.Now().After(deadline) {
			t.Fatalf("the console did not end within %v; got %q", timeout, buf.String())
		}
		out.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck // a deadline that cannot be set shows in the read
		chunk := make([]byte, 4096)
		n, err := out.Read(chunk)
		buf.Write(chunk[:n])
		if errors.Is(err, os.ErrDeadlineExceeded) || err == nil {
			continue
		}
		return buf.Bytes(), err
	}
}

// firstConsoleLine returns the first line of the console, without the
// carriage return the terminal adds.
func firstConsoleLine(t *testing.T, out *os.File) string {
	t.Helper()
	return strings.TrimSpace(string(readUntil(t, out, "\n", 10*time.Second)))
}

// waitBounded waits for the child with a time limit: a Wait that never
// returns would otherwise only fail at the test's own timeout.
func waitBounded(t *testing.T, p *Process, timeout time.Duration) (int, error) {
	t.Helper()
	type exit struct {
		code int
		err  error
	}
	ch := make(chan exit, 1)
	go func() {
		code, err := p.Wait()
		ch <- exit{code, err}
	}()
	select {
	case e := <-ch:
		return e.code, e.err
	case <-time.After(timeout):
		t.Fatalf("Wait did not return within %v", timeout)
		return 0, nil
	}
}

// closeBounded is Close under a time limit.
func closeBounded(t *testing.T, p *Process) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		p.Close() //nolint:errcheck // a failed close is what the caller of Close reports
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("Close did not return within 5s")
	}
}

// TestConsole checks the pseudo-terminal path: the same session and process
// group as a pipe child, with a terminal instead of pipes.
func TestConsole(t *testing.T) {
	p, err := Start(Options{
		Args:    []string{"sh"},
		Console: &ConsoleOptions{Cols: 120, Rows: 30},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Close()
	in, out := console(t, p)

	// The terminal echoes what is typed, so the command is spelled in a way
	// its echo does not contain the marker.
	if _, err := io.WriteString(in, "echo pty-\"ok\"\n"); err != nil {
		t.Fatalf("writing console input: %v", err)
	}
	got := readUntil(t, out, "pty-ok", 10*time.Second)
	t.Logf("console output: %q", strings.TrimSpace(string(got)))
	if bytes.Contains(got, []byte("job control")) {
		t.Errorf("the shell did not get its terminal as controlling terminal: %q", got)
	}

	if _, err := io.WriteString(in, "exit 7\n"); err != nil {
		t.Fatalf("writing console input: %v", err)
	}
	// Read meanwhile, as whoever runs a console child has to: on macOS a
	// session leader does not finish exiting while its terminal holds
	// output that nobody has read.
	ended := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, out)
		ended <- err
	}()
	if code, err := waitBounded(t, p, 10*time.Second); err != nil {
		t.Fatalf("Wait: %v", err)
	} else if code != 7 {
		t.Errorf("exit code = %d, want 7", code)
	}
	// Nothing holds the terminal any more, the parent included, so its end
	// is reported now rather than at Close.
	select {
	case err := <-ended:
		t.Logf("the console ended with: %v", err)
	case <-time.After(5 * time.Second):
		t.Errorf("the console did not report its end after the child exited")
	}
}

// TestConsoleIsATerminal checks that the child really has a terminal: its
// standard streams are one, it has a controlling terminal to reopen, and on
// pipes it has neither.
func TestConsoleIsATerminal(t *testing.T) {
	// /dev/tty opens only for a process with a controlling terminal.
	args := []string{"sh", "-c", `[ -t 0 ] && [ -t 1 ] && (: < /dev/tty) && echo tty`}
	p, err := Start(Options{Args: args, Console: &ConsoleOptions{}})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Close()
	_, out := console(t, p)
	readUntil(t, out, "tty", 10*time.Second)
	if code, err := waitBounded(t, p, 10*time.Second); err != nil || code != 0 {
		t.Errorf("Wait = %d, %v; want 0, nil", code, err)
	}

	q, err := Start(Options{Args: args})
	if err != nil {
		t.Fatalf("Start on pipes: %v", err)
	}
	outPipes, _, err := drain(q)
	if err != nil {
		t.Fatalf("reading output: %v", err)
	}
	q.Close()
	if strings.Contains(string(outPipes), "tty") {
		t.Errorf("on pipes the child found a terminal: %q", outPipes)
	}
}

// TestConsoleChildInheritsOnlyTheTerminal checks that the child gets the
// slave side of its terminal and nothing of the master: a descriptor without
// close-on-exec would reach every process of the tree.
func TestConsoleChildInheritsOnlyTheTerminal(t *testing.T) {
	list, slave := "ls -l /proc/self/fd", "/dev/pts/"
	if runtime.GOOS == "darwin" {
		// No /proc there. lsof tells the two sides apart by name.
		list, slave = "lsof -p $$ -a -d 0-255 -Fn", "/dev/ttys"
	}
	p, err := Start(Options{
		Args:    []string{"sh", "-c", list},
		Console: &ConsoleOptions{},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Close()
	_, out := console(t, p)
	got := readUntil(t, out, slave, 10*time.Second)
	rest, _ := readToEnd(t, out, 5*time.Second) // before Wait: see TestConsole
	if code, err := waitBounded(t, p, 10*time.Second); err != nil || code != 0 {
		t.Fatalf("Wait = %d, %v; want 0, nil", code, err)
	}
	got = append(got, rest...)
	t.Logf("descriptors of the child:\n%s", strings.TrimSpace(string(got)))
	if bytes.Contains(got, []byte("ptmx")) {
		t.Errorf("the child holds the master side of its terminal")
	}
}

// TestConsoleLineBuffers shows what a terminal is for. awk prints one line,
// waits for a line of input, and prints another: on a terminal the first line
// is let go at once, on a pipe it is held back until the program ends. (It
// has to wait on its input rather than on a command of its own, which makes
// awk flush.)
func TestConsoleLineBuffers(t *testing.T) {
	args := []string{"awk", `{ print "second"; exit } BEGIN { print "first" }`}

	p, err := Start(Options{Args: args, Console: &ConsoleOptions{}})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Close()
	in, out := console(t, p)
	// Nobody has written anything yet.
	readUntil(t, out, "first", 10*time.Second)
	if _, err := io.WriteString(in, "\n"); err != nil {
		t.Fatalf("writing console input: %v", err)
	}
	readUntil(t, out, "second", 10*time.Second)
	if code, err := waitBounded(t, p, 10*time.Second); err != nil || code != 0 {
		t.Errorf("Wait = %d, %v; want 0, nil", code, err)
	}

	q, err := Start(Options{Args: args, Stdin: true})
	if err != nil {
		t.Fatalf("Start on pipes: %v", err)
	}
	outPipes, ok := q.Stdout().(*os.File)
	if !ok {
		t.Fatalf("Stdout is %T, want *os.File for deadlines", q.Stdout())
	}
	outPipes.SetReadDeadline(time.Now().Add(300 * time.Millisecond)) //nolint:errcheck // a deadline that cannot be set shows in the read
	early := make([]byte, 64)
	if n, err := outPipes.Read(early); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("on pipes %q arrived before the program ended, with error %v", early[:n], err)
	}
	if _, err := io.WriteString(q.Stdin(), "\n"); err != nil {
		t.Fatalf("writing stdin: %v", err)
	}
	outPipes.SetReadDeadline(time.Time{}) //nolint:errcheck // a deadline that cannot be set shows in the read
	piped, _, err := drain(q)
	if err != nil {
		t.Fatalf("reading output: %v", err)
	}
	q.Close()
	if !strings.Contains(string(piped), "first\nsecond\n") {
		t.Errorf("on pipes the output came out as %q, want both lines at the end", piped)
	}
}

// TestConsoleResize checks the size the child starts with, a change of it,
// and that the change leaves the console with its deadlines.
func TestConsoleResize(t *testing.T) {
	// A shell without a prompt, so that the terminal is silent between the
	// sizes it reports.
	p, err := Start(Options{
		Args:    []string{"sh", "-c", "stty size; while read line; do stty size; done"},
		Console: &ConsoleOptions{Cols: 100, Rows: 40},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Close()
	in, out := console(t, p)
	// stty size prints rows then columns.
	readUntil(t, out, "40 100", 10*time.Second)

	if err := p.Resize(120, 50); err != nil {
		t.Fatalf("Resize: %v", err)
	}
	if _, err := io.WriteString(in, "\n"); err != nil {
		t.Fatalf("writing console input: %v", err)
	}
	readUntil(t, out, "50 120", 10*time.Second)

	for _, size := range [][2]int{{0, 0}, {-1, 50}, {120, 0}} {
		if err := p.Resize(size[0], size[1]); err == nil {
			t.Errorf("Resize to %dx%d succeeded, want an error", size[0], size[1])
		}
	}
	// A resize must not switch the terminal to blocking mode: the deadlines
	// of a reader stop working on a blocking one.
	out.SetReadDeadline(time.Now().Add(200 * time.Millisecond)) //nolint:errcheck // a deadline that cannot be set shows in the read
	if _, err := out.Read(make([]byte, 16)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("reading an idle console after a resize: %v, want a deadline", err)
	}
}

// TestConsoleOptionCombinations checks the options a console child cannot be
// started with, the same ones Windows refuses.
func TestConsoleOptionCombinations(t *testing.T) {
	for name, opts := range map[string]Options{
		"Stdin":    {Args: []string{"sh", "-c", "exit 0"}, Console: &ConsoleOptions{}, Stdin: true},
		"NoWindow": {Args: []string{"sh", "-c", "exit 0"}, Console: &ConsoleOptions{}, NoWindow: true},
	} {
		if p, err := Start(opts); err == nil {
			p.Close() //nolint:errcheck // the failed check is the leak
			t.Errorf("Console with %s started; want it refused", name)
		}
	}
}

// TestConsoleKillEndsTree is TestKillEndsTree for a console child: the
// terminal changes nothing about the process group.
func TestConsoleKillEndsTree(t *testing.T) {
	p, err := Start(Options{Args: spawner(true), Console: &ConsoleOptions{}})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Close()
	_, out := console(t, p)
	pid := spawnedPID(t, out)
	if !alive(pid) {
		t.Fatalf("grandchild %d is not running", pid)
	}
	if err := p.Kill(); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	if err := p.Kill(); err != nil {
		t.Errorf("second Kill: %v, want it to be harmless", err)
	}
	if code, err := waitBounded(t, p, 10*time.Second); err != nil {
		t.Fatalf("Wait: %v", err)
	} else if code == 0 {
		t.Errorf("a killed process exited 0")
	}
	if !groupGone(p, pid, 5*time.Second) {
		t.Errorf("process group %d or grandchild %d survived Kill", p.Pid(), pid)
	}
}

// TestConsoleCloseUndrained checks that Close does not wait for output
// nobody reads: the child talks more than the terminal can hold, and Close
// still returns at once.
func TestConsoleCloseUndrained(t *testing.T) {
	p, err := Start(Options{
		Args:    []string{"sh", "-c", "while :; do echo spam; done"},
		Console: &ConsoleOptions{},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	_, out := console(t, p)
	// Let the child fill the terminal and block on it.
	time.Sleep(500 * time.Millisecond)
	closeBounded(t, p)
	if code, err := waitBounded(t, p, 5*time.Second); err != nil || code == 0 {
		t.Errorf("Wait after Close = %d, %v; want a non-zero code, nil", code, err)
	}
	if _, err := out.Read(make([]byte, 16)); err == nil {
		t.Errorf("reading the console of a closed process succeeded, want an error")
	}
	if p.ConsoleOut() != nil || p.ConsoleIn() != nil {
		t.Errorf("the console is still there after Close")
	}
	if err := p.Resize(80, 24); !errors.Is(err, ErrUnsupported) {
		t.Errorf("Resize after Close = %v, want ErrUnsupported", err)
	}
}

// TestConsoleCloseWakesReader checks that Close releases a reader blocked on
// the console: the child is silent, so only Close can end the read.
func TestConsoleCloseWakesReader(t *testing.T) {
	p, err := Start(Options{Args: []string{"sh", "-c", "sleep 300"}, Console: &ConsoleOptions{}})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	_, out := console(t, p)
	read := make(chan error, 1)
	go func() {
		_, err := out.Read(make([]byte, 16))
		read <- err
	}()
	select {
	case err := <-read:
		t.Fatalf("the console yielded %v before Close", err)
	case <-time.After(300 * time.Millisecond):
	}
	closeBounded(t, p)
	select {
	case err := <-read:
		if err == nil {
			t.Fatalf("a read blocked on the console returned without an error")
		}
		t.Logf("the blocked read ended with: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatalf("Close did not release a reader blocked on the console")
	}
	if code, err := waitBounded(t, p, 5*time.Second); err != nil || code == 0 {
		t.Errorf("Wait after Close = %d, %v; want a non-zero code, nil", code, err)
	}
}

// hungUp reports whether err is what a terminal says once nothing is left on
// its other side: Close ends the processes first, and takes the terminal
// away a moment later.
func hungUp(err error) bool { return errors.Is(err, io.EOF) || errors.Is(err, syscall.EIO) }

// TestConsoleCloseRacesResize runs Resize and both console streams against
// Close, for the race detector: the terminal is taken away under a lock, and
// whoever got hold of it just before then finds a closed file, not a
// descriptor the system has handed to something else.
func TestConsoleCloseRacesResize(t *testing.T) {
	p, err := Start(Options{Args: []string{"sh", "-c", "sleep 300"}, Console: &ConsoleOptions{}})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	in, out := console(t, p)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			time.Sleep(time.Millisecond)
			if err := p.Resize(80+i%20, 24); err != nil {
				if !errors.Is(err, os.ErrClosed) && !errors.Is(err, ErrUnsupported) {
					t.Errorf("Resize against Close: %v", err)
				}
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			out.SetReadDeadline(time.Now().Add(20 * time.Millisecond)) //nolint:errcheck // a deadline that cannot be set shows in the read
			if _, err := out.Read(make([]byte, 16)); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
				if !errors.Is(err, os.ErrClosed) && !hungUp(err) {
					t.Errorf("reading against Close: %v", err)
				}
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			time.Sleep(time.Millisecond)
			// Nothing is written: an empty write only touches the file.
			if _, err := in.Write(nil); err != nil {
				if !errors.Is(err, os.ErrClosed) && !hungUp(err) {
					t.Errorf("writing against Close: %v", err)
				}
				return
			}
		}
	}()
	time.Sleep(200 * time.Millisecond)
	closeBounded(t, p)
	wg.Wait()
}

// spawnerKeepingHup is spawner(false) with a leftover that survives the main
// process. The terminal sends SIGHUP to its foreground group when the session
// leader, the main process, exits, and a plain sleep dies of it. Here the
// shell ignores the signal before it forks, so the leftover is born ignoring
// it: a leftover that set the trap itself would race the exit.
func spawnerKeepingHup() []string {
	return []string{"sh", "-c", `trap "" HUP; sleep 300 & echo $!; `}
}

// spawnedPID returns the PID a spawner prints as its first line.
func spawnedPID(t *testing.T, out *os.File) int {
	t.Helper()
	pid, err := strconv.Atoi(firstConsoleLine(t, out))
	if err != nil {
		t.Fatalf("child did not print a PID: %v", err)
	}
	return pid
}

// TestConsoleLeftoverEndsOnClose is TestLeftoverEndsOnClose for a console
// child. The terminal hangs up when the session leader, the main process,
// exits: what it left behind gets SIGHUP and dies of it, unless it ignores
// the signal, and then it keeps the terminal open until Close.
func TestConsoleLeftoverEndsOnClose(t *testing.T) {
	t.Run("plain", func(t *testing.T) {
		p, err := Start(Options{Args: spawner(false), Console: &ConsoleOptions{}})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer p.Close()
		_, out := console(t, p)
		pid := spawnedPID(t, out)
		if code, err := waitBounded(t, p, 10*time.Second); err != nil || code != 0 {
			t.Fatalf("Wait = %d, %v; want 0, nil", code, err)
		}
		// The hangup ends the leftover, though not before Wait returns.
		if !groupGone(p, pid, 5*time.Second) {
			t.Errorf("leftover %d survived the hangup of the terminal", pid)
		}
		if _, err := readToEnd(t, out, 5*time.Second); err == nil {
			t.Errorf("the console did not report its end after the hangup")
		}
	})

	t.Run("ignoring SIGHUP", func(t *testing.T) {
		p, err := Start(Options{Args: spawnerKeepingHup(), Console: &ConsoleOptions{}})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		_, out := console(t, p)
		pid := spawnedPID(t, out)
		if code, err := waitBounded(t, p, 10*time.Second); err != nil || code != 0 {
			t.Fatalf("Wait = %d, %v; want 0, nil", code, err)
		}
		if !alive(pid) {
			t.Fatalf("leftover %d ended on its own, before Close", pid)
		}
		// The leftover holds the terminal, so the output does not end at the
		// main process's exit either. macOS takes a terminal away from
		// everyone when its session's leader exits, so there it does end.
		out.SetReadDeadline(time.Now().Add(300 * time.Millisecond)) //nolint:errcheck // a deadline that cannot be set shows in the read
		if _, err := out.Read(make([]byte, 16)); runtime.GOOS != "darwin" && !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("the console ended at the main process's exit although leftover %d holds it: %v", pid, err)
		}
		closeBounded(t, p)
		if !groupGone(p, pid, 5*time.Second) {
			t.Errorf("leftover %d survived Close", pid)
		}
		if _, err := out.Read(make([]byte, 16)); err == nil {
			t.Errorf("reading the console of a closed process succeeded, want an error")
		}
	})
}
