//go:build windows

package client_test

import (
	"context"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"tailpaw/internal/client"
	"tailpaw/internal/testutil"
)

// hasOnWindowsDevice reports whether the device's default shell,
// PowerShell, can find a program.
func hasOnWindowsDevice(t *testing.T, s *client.Session, prog string) bool {
	t.Helper()
	res, err := s.Exec(context.Background(),
		"if (Get-Command -ErrorAction SilentlyContinue -Name "+prog+") { exit 0 }; exit 1", client.ExecOptions{Wait: 10 * time.Second})
	return err == nil && res.Outcome == "success"
}

// numberIn is the first number with more than one digit in what a program
// printed: what `os.getpid()` answered.
func numberIn(out string) int {
	m := regexp.MustCompile(`\b(\d{2,})\b`).FindStringSubmatch(out)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// processRunning reports whether a process with this number is still there.
func processRunning(pid int) bool {
	out, err := exec.Command("tasklist", "/FI", "PID eq "+strconv.Itoa(pid), "/FO", "CSV", "/NH").CombinedOutput()
	return err == nil && strings.Contains(string(out), `"`+strconv.Itoa(pid)+`"`)
}

// TestPtyInteractiveProgramsOnWindows is the Windows half of the
// acceptance test for terminals: the programs an interactive session
// exists for, `python -i` and an editor, driven a step at a time through
// a terminal task, on a terminal whose size changes under them. The Linux
// half is TestPtyInteractivePrograms. It needs the programs on the
// "device", which is this machine: `py`, the Python launcher, and `nvim`.
//
// Both are a further test of what a terminal leaves behind. `py` is an
// app execution alias: what it starts is outside the task's Job Object,
// so a terminal closed while the interpreter runs ends it by the
// parent-and-child walk (internal/winproc/tree_windows.go), not by the
// Job. And nothing either program keeps for itself, history or swap
// files, may land in the person's own files: each gets directories of its
// own.
func TestPtyInteractiveProgramsOnWindows(t *testing.T) {
	ptyTestEnabled(t)
	device := everyDevice(t)
	c := testutil.NewClient(t, device)
	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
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

	if hasOnWindowsDevice(t, s, "py") {
		t.Run("python -i", func(t *testing.T) {
			// The interpreter's history, if this one keeps any, belongs to
			// the test: it gets a home of its own.
			home := t.TempDir()
			opened, err := s.PtyOpen(ctx, client.PTYOptions{Command: "py -i -q", Env: map[string]string{"HOME": home, "USERPROFILE": home}, Cols: 100, Rows: 30})
			if err != nil || opened.Task.ID == "" {
				t.Fatalf("pty_open: %v %+v", err, opened)
			}
			id := opened.Task.ID
			defer s.PtyClose(ctx, id) //nolint:errcheck // in case the test lets go
			// The interpreter's prompt: it is waiting for input.
			prompt, at := readTerminal(t, s, id, 0, ">>>", 30*time.Second)
			t.Logf("startup: %q", client.StripANSI([]byte(prompt)))
			// What is typed is answered. The interpreter of Python 3.13 and
			// later colors its prompt and what it prints, escape sequences
			// between the characters: the text is read without them. What
			// is waited for is in the answer only: the echo of a command
			// starts with the prompt, which says nothing of an answer.
			s.PtyWrite(ctx, id, []byte("1+1\r")) //nolint:errcheck // asserted by the answer
			out, at := readTerminal(t, s, id, at, "\r\n2\r\n", 10*time.Second)
			answer := string(client.StripANSI([]byte(out)))
			if !strings.Contains(answer, "1+1") {
				t.Errorf("the interpreter did not echo what was typed: %q", answer)
			}
			if !regexp.MustCompile(`(?:^|[\r\n])2(?:[\r\n]|$)`).MatchString(answer) {
				t.Errorf("the interpreter did not answer 2 on a line of its own: %q", answer)
			}
			// The terminal follows a resize, and the program can tell.
			if err := s.PtyResize(ctx, id, 137, 41); err != nil {
				t.Fatalf("pty_resize: %v", err)
			}
			s.PtyWrite(ctx, id, []byte("import shutil; shutil.get_terminal_size()\r")) //nolint:errcheck
			raw, _ := readTerminal(t, s, id, at, "terminal_size(columns=", 10*time.Second)
			sized := string(client.StripANSI([]byte(raw)))
			if !strings.Contains(sized, "columns=137") || !strings.Contains(sized, "lines=41") {
				t.Errorf("the interpreter did not see the new size: %q", sized)
			}
			// Leaving it the ordinary way ends the task cleanly.
			s.PtyWrite(ctx, id, []byte("exit()\r")) //nolint:errcheck
			info, err := s.TaskGet(ctx, id, 15*time.Second)
			if err != nil || info.Status != "finished" || info.Outcome != "success" {
				last, _ := s.PtyRead(ctx, id, at, 0, 0)
				t.Errorf("after exit(): %+v %v; the terminal said %q", info, err, last.Data)
			}
		})
	} else {
		t.Log("py is not on the device; that part is not run")
	}

	if hasOnWindowsDevice(t, s, "nvim") {
		t.Run("nvim", func(t *testing.T) {
			// Everything the editor would keep for itself, and the file it
			// edits, are in a directory of this test's: -u NONE reads no
			// config, -i NONE no shada, -n writes no swap file.
			dir := t.TempDir()
			file := filepath.Join(dir, "tailpaw-nvim-test.txt")
			opened, err := s.PtyOpen(ctx, client.PTYOptions{
				Command: `nvim -u NONE -N -i NONE -n "` + file + `"`,
				Env: map[string]string{
					"XDG_CONFIG_HOME": dir, "XDG_DATA_HOME": dir, "XDG_STATE_HOME": dir, "XDG_CACHE_HOME": dir,
					"NVIM_LOG_FILE": filepath.Join(dir, "nvim.log"),
				},
				Cols: 100, Rows: 30,
			})
			if err != nil || opened.Task.ID == "" {
				t.Fatalf("pty_open: %v %+v", err, opened)
			}
			id := opened.Task.ID
			defer s.PtyClose(ctx, id) //nolint:errcheck
			// The editor has started once it has drawn its empty buffer.
			_, at := readTerminal(t, s, id, 0, "~", 30*time.Second)
			// Enter insert mode, type, leave it, and save and quit.
			for _, keys := range []string{"ihello from nvim", "\x1b", ":wq\r"} {
				if _, err := s.PtyWrite(ctx, id, []byte(keys)); err != nil {
					t.Fatalf("pty_write %q: %v", keys, err)
				}
			}
			info, err := s.TaskGet(ctx, id, 15*time.Second)
			if err != nil || info.Status != "finished" || info.Outcome != "success" {
				out, _ := s.PtyRead(ctx, id, at, 0, 0)
				t.Fatalf("nvim did not quit cleanly: %+v %v; the terminal said %q", info, err, out.Data)
			}
			data, _, err := s.ReadFile(ctx, file, 0)
			if got := strings.ReplaceAll(string(data), "\r\n", "\n"); err != nil || got != "hello from nvim\n" {
				t.Errorf("what nvim saved = %q, %v", data, err)
			}
		})
	} else {
		t.Log("nvim is not on the device; that part is not run")
	}

	if !hasOnWindowsDevice(t, s, "py") {
		return
	}
	t.Run("closed while the interpreter runs", func(t *testing.T) {
		home := t.TempDir()
		opened, err := s.PtyOpen(ctx, client.PTYOptions{Command: "py -i -q", Env: map[string]string{"HOME": home, "USERPROFILE": home}, Cols: 100, Rows: 30})
		if err != nil || opened.Task.ID == "" {
			t.Fatalf("pty_open: %v %+v", err, opened)
		}
		id := opened.Task.ID
		defer s.PtyClose(ctx, id) //nolint:errcheck // in case the test lets go
		_, at := readTerminal(t, s, id, 0, ">>>", 30*time.Second)
		// The interpreter's own process number, to look for it afterwards.
		s.PtyWrite(ctx, id, []byte("import os; os.getpid()\r"))         //nolint:errcheck
		raw, _ := readTerminal(t, s, id, at, "\r\n>>>", 10*time.Second) // the prompt on a line of its own: the answer is in
		out := string(client.StripANSI([]byte(raw)))
		pid := numberIn(out)
		if pid == 0 || !processRunning(pid) {
			t.Fatalf("the interpreter did not tell a process number of its own that is running: %q", out)
		}
		if _, err := s.PtyClose(ctx, id); err != nil {
			t.Fatalf("pty_close: %v", err)
		}
		deadline := time.Now().Add(10 * time.Second)
		for processRunning(pid) && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		if processRunning(pid) {
			t.Errorf("process %d, started through the py alias, outlived the terminal that ran it", pid)
		}
	})
}
