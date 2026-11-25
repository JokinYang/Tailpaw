//go:build windows

package shellrun

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"tailpaw/internal/winproc"
)

// ansiSequence is a CSI escape sequence.
var ansiSequence = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]")

// terminal is the output of a terminal as it comes, read from the moment
// it starts: these pipes have no deadlines, so nobody may wait on a read
// for a purpose of their own.
type terminal struct {
	mu  sync.Mutex
	all []byte
}

func readTerminal(p *winproc.Process) *terminal {
	t := &terminal{}
	// Taken once: after the process is closed there is no console to ask.
	r := p.ConsoleOut()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := r.Read(buf)
			t.mu.Lock()
			t.all = append(t.all, buf[:n]...)
			t.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return t
}

// soFar is everything the terminal has said.
func (t *terminal) soFar() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.all...)
}

// count is how many times s has been said so far.
func (t *terminal) count(s []byte) int { return bytes.Count(t.soFar(), s) }

// await waits until s has been said times times, and says whether it was.
func (t *terminal) await(s string, times int, within time.Duration) bool {
	deadline := time.Now().Add(within)
	for t.count([]byte(s)) < times && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	return t.count([]byte(s)) >= times
}

// shown is the terminal as a person would read it, for a message.
func (t *terminal) shown() string { return string(ansiSequence.ReplaceAll(t.soFar(), nil)) }

// TestInteractiveShellKeepsItsHistoryToItself: a PowerShell started for a
// terminal shows nothing after its prompts but the prompts, and keeps what
// is typed there out of the history of the user's own terminals.
//
// PSReadLine's default is otherwise on both counts. Its guess at the next
// command stands after the prompt as good as typed, to whatever reads the
// terminal an agent above all, until something else is. And it keeps every
// line typed in the one history file of the user's terminals, where tests
// that type into a shell have no business leaving lines.
//
// It needs a real terminal: TAILPAW_TEST_PTY=1.
func TestInteractiveShellKeepsItsHistoryToItself(t *testing.T) {
	if os.Getenv("TAILPAW_TEST_PTY") != "1" {
		t.Skip("set TAILPAW_TEST_PTY=1: starts the shell on a terminal")
	}
	opts, err := Interactive(PowerShell, nil)
	if err != nil {
		t.Fatal(err)
	}
	opts.Console = &winproc.ConsoleOptions{Cols: 140, Rows: 30}
	p, err := winproc.Start(opts)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Close() //nolint:errcheck
	out := readTerminal(p)

	// The shell is there, waiting, and runs what is typed: a line is said
	// once as it is typed and once as it comes out.
	if !out.await("PS ", 1, 20*time.Second) {
		t.Fatalf("no PowerShell prompt came:\n%s", out.shown())
	}
	p.ConsoleIn().Write([]byte("Write-Output typed-once\r")) //nolint:errcheck // read back below
	if !out.await("typed-once\r\n", 1, 20*time.Second) || !out.await("PS ", 2, 20*time.Second) {
		t.Fatalf("what was typed was not run:\n%s", out.shown())
	}

	// The shell's own word for both settings.
	for _, probe := range []struct{ typed, want string }{
		{"(Get-PSReadLineOption).PredictionSource", "None"},
		{"(Get-PSReadLineOption).HistorySaveStyle", "SaveNothing"},
	} {
		p.ConsoleIn().Write([]byte(probe.typed + "\r")) //nolint:errcheck
		if !out.await(probe.want+"\r\n", 1, 20*time.Second) {
			t.Errorf("%s did not answer %s:\n%s", probe.typed, probe.want, out.shown())
		}
	}

	// Nothing is guessed after a prompt: what was run before is not drawn
	// at the next one as good as typed.
	at := out.count([]byte("PS "))
	p.ConsoleIn().Write([]byte("Write-Output the-line-just-run\r")) //nolint:errcheck
	if !out.await("the-line-just-run\r\n", 1, 20*time.Second) || !out.await("PS ", at+1, 20*time.Second) {
		t.Fatalf("what was typed was not run:\n%s", out.shown())
	}
	time.Sleep(1500 * time.Millisecond) // a guess is drawn as the prompt is
	screen := out.shown()
	prompt := screen[strings.LastIndex(screen, "PS "):]
	if strings.Contains(prompt, "the-line-just-run") {
		t.Errorf("the shell drew what was run before after its prompt, as good as typed:\n%q", prompt)
	}
}
