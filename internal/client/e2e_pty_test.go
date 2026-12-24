package client_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"tailpaw/internal/client"
	"tailpaw/internal/testutil"
)

// ptyTestEnabled gates a test that drives real interactive programs: it needs
// them on the device, and a terminal to drive them on.
func ptyTestEnabled(t *testing.T) {
	if os.Getenv("TAILPAW_TEST_PTY") == "" {
		t.Skip("set TAILPAW_TEST_PTY=1 to drive real interactive programs")
	}
}

// readTerminal reads a terminal's output until want is in it, without
// escape sequences, from the offset after what was read before.
func readTerminal(t *testing.T, s *client.Session, id string, from int64, want string, within time.Duration) (string, int64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	var got []byte
	for !strings.Contains(string(client.StripANSI(got)), want) {
		res, err := s.PtyRead(ctx, id, from+int64(len(got)), 0, 2*time.Second)
		if err != nil {
			t.Fatalf("reading the terminal until %q: %v (so far %q)", want, err, got)
		}
		if len(res.Data) == 0 && res.EOF {
			t.Fatalf("the terminal ended before it said %q; it said %q", want, got)
		}
		got = append(got, res.Data...)
	}
	return string(got), from + int64(len(got))
}

// hasOnDevice reports whether the device's shell can find a program.
func hasOnDevice(t *testing.T, s *client.Session, prog string) bool {
	t.Helper()
	res, err := s.Exec(context.Background(), "command -v "+prog, client.ExecOptions{Wait: 10 * time.Second})
	return err == nil && res.Outcome == "success"
}

// TestPtyInteractivePrograms is the acceptance test for terminals: the
// programs an interactive session exists for, `python -i` and `vim`,
// driven a step at a time through a terminal task, on a terminal whose
// size changes under them.
func TestPtyInteractivePrograms(t *testing.T) {
	ptyTestEnabled(t)
	if runtime.GOOS == "windows" {
		// The programs are Unix ones. Windows terminals are covered by the
		// interactive-shell tests in packages sshserver and agent.
		t.Skip("python3 and vim are driven on Linux and macOS; Windows terminals are covered elsewhere")
	}
	device := everyDevice(t)
	c := testutil.NewClient(t, device)
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	code, _ := device.OpenPairing(true)
	if _, err := c.PairLAN(ctx, testutil.Find(t, c, device), code, "laptop"); err != nil {
		t.Fatalf("pairing: %v", err)
	}
	s, err := c.Connect(ctx, "bench-01", client.ConnectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if hasOnDevice(t, s, "python3") {
		t.Run("python -i", func(t *testing.T) {
			// The interpreter keeps a history of what was typed at it, in the
			// home directory. This one gets a home of its own: what a test
			// types is nobody's history.
			opened, err := s.PtyOpen(ctx, client.PTYOptions{Command: "python3 -i -q", Env: map[string]string{"HOME": t.TempDir()}, Cols: 100, Rows: 30})
			if err != nil || opened.Task.ID == "" {
				t.Fatalf("pty_open: %v %+v", err, opened)
			}
			id := opened.Task.ID
			defer s.PtyClose(ctx, id) //nolint:errcheck // in case the test lets go
			// The interpreter's prompt: it is waiting for input.
			prompt, at := readTerminal(t, s, id, 0, ">>>", 20*time.Second)
			t.Logf("startup: %q", prompt)
			// What is typed is answered.
			s.PtyWrite(ctx, id, []byte("1+1\r")) //nolint:errcheck // asserted by the answer
			out, _ := readTerminal(t, s, id, at, "2\r\n>>>", 10*time.Second)
			// Python colors what is typed at it since 3.14.
			if !strings.Contains(string(client.StripANSI([]byte(out))), "1+1") {
				t.Errorf("the interpreter did not echo what was typed: %q", out)
			}
			// The terminal follows a resize, and the program can tell.
			if err := s.PtyResize(ctx, id, 137, 41); err != nil {
				t.Fatalf("pty_resize: %v", err)
			}
			s.PtyWrite(ctx, id, []byte("import shutil; shutil.get_terminal_size()\r")) //nolint:errcheck
			sized, _ := readTerminal(t, s, id, at, "os.terminal_size", 10*time.Second)
			sized = string(client.StripANSI([]byte(sized)))
			if !strings.Contains(sized, "137") || !strings.Contains(sized, "41") {
				t.Errorf("the interpreter did not see the new size: %q", sized)
			}
			closed, err := s.PtyClose(ctx, id)
			if err != nil || closed.Status != "finished" {
				t.Errorf("pty_close = %+v, %v", closed, err)
			}
		})
	} else {
		t.Log("python3 is not on the device; that part is not run")
	}

	if hasOnDevice(t, s, "vim") {
		t.Run("vim", func(t *testing.T) {
			file := filepath.Join(os.TempDir(), "tailpaw-vim-test.txt")
			os.Remove(file) //nolint:errcheck // a leftover of an earlier run
			// -u NONE: no vimrc, so nothing on the device changes what the
			// keys below mean. -i NONE: no viminfo, so the test's marks and
			// typed text stay out of the person's own.
			opened, err := s.PtyOpen(ctx, client.PTYOptions{Command: "vim -u NONE -N -i NONE " + file, Cols: 100, Rows: 30})
			if err != nil || opened.Task.ID == "" {
				t.Fatalf("pty_open: %v %+v", err, opened)
			}
			id := opened.Task.ID
			defer s.PtyClose(ctx, id) //nolint:errcheck
			// Vim has started once it has drawn its empty buffer.
			_, at := readTerminal(t, s, id, 0, "~", 20*time.Second)
			// Enter insert mode, type, leave it, and save and quit.
			for _, keys := range []string{"ihello from vim", "\x1b", ":wq\r"} {
				if _, err := s.PtyWrite(ctx, id, []byte(keys)); err != nil {
					t.Fatalf("pty_write %q: %v", keys, err)
				}
			}
			info, err := s.TaskGet(ctx, id, 15*time.Second)
			if err != nil || info.Status != "finished" || info.Outcome != "success" {
				out, _ := s.PtyRead(ctx, id, at, 0, 0)
				t.Fatalf("vim did not quit cleanly: %+v %v; the terminal said %q", info, err, out.Data)
			}
			data, _, err := s.ReadFile(ctx, file, 0)
			if err != nil || string(data) != "hello from vim\n" {
				t.Errorf("what vim saved = %q, %v", data, err)
			}
		})
	} else {
		t.Log("vim is not on the device; that part is not run")
	}
}
