//go:build windows

package winproc

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/text/encoding/simplifiedchinese"
)

// The tests in this file are measurements, not checks of the package: they
// answer questions about this Windows machine that Tailpaw's design depends
// on. They start real programs, and one of them briefly shows a console
// window, so they only run on request.

var procFreeConsole = kernel32.NewProc("FreeConsole")

func spikeEnabled(t *testing.T, why string) {
	t.Helper()
	if os.Getenv("TAILPAW_SPIKE") == "" {
		t.Skipf("set TAILPAW_SPIKE=1: %s", why)
	}
}

type procEntry struct {
	pid  uint32
	ppid uint32
	name string
}

func processList(t *testing.T) []procEntry {
	t.Helper()
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		t.Fatalf("process snapshot: %v", err)
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	var list []procEntry
	for err := windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		list = append(list, procEntry{
			pid:  pe.ProcessID,
			ppid: pe.ParentProcessID,
			name: strings.ToLower(windows.UTF16ToString(pe.ExeFile[:])),
		})
	}
	return list
}

// visibleWindows counts the visible top-level windows owned by owners.
func visibleWindows(owners map[uint32]bool) int {
	count := 0
	cb := syscall.NewCallback(func(hwnd windows.HWND, _ uintptr) uintptr {
		var pid uint32
		if _, err := windows.GetWindowThreadProcessId(hwnd, &pid); err == nil && owners[pid] && windows.IsWindowVisible(hwnd) {
			count++
		}
		return 1 // keep enumerating
	})
	windows.EnumWindows(cb, nil) //nolint:errcheck // a failed enumeration reads as zero windows, which the test reports
	return count
}

// TestConhostHeadless answers how the agent can be started at login without
// leaving a console window on the desktop.
//
// Windows starts Run-key entries with ShellExecute from a process that has
// no console, so that is how both cases are launched here; a CreateProcess
// with redirected pipes is a different situation and gave different results.
// This process first drops its own console to match. Windows reports a
// console window as owned by the program that requested the console rather
// than by its host, so windows are counted for every process that appeared.
func TestConhostHeadless(t *testing.T) {
	spikeEnabled(t, "the control case shows a console window for a few seconds")
	if r, _, err := procFreeConsole.Call(); r == 0 {
		t.Fatalf("FreeConsole: %v", err)
	}

	for _, tc := range []struct {
		name        string
		prefix      []string
		wantVisible bool
	}{
		{name: "cmd.exe, started as the Run key starts it (control)", wantVisible: true},
		{name: "conhost.exe --headless cmd.exe", prefix: []string{"conhost.exe", "--headless"}},
	} {
		marker := filepath.Join(t.TempDir(), "ran.txt")
		// The command keeps its console for a few seconds so there is
		// something to look at, and leaves a file to prove that it ran. The
		// path is not quoted: cmd.exe reads its command line literally and
		// takes no notice of the \" that command-line escaping produces.
		script := fmt.Sprintf(`ping -n 4 127.0.0.1 >nul & echo ran> %s`, marker)
		args := append(append([]string{}, tc.prefix...), "cmd.exe", "/d", "/c", script)

		known := map[uint32]bool{}
		for _, e := range processList(t) {
			known[e.pid] = true
		}
		shellExecute(t, args[0], args[1:], t.TempDir())

		time.Sleep(1500 * time.Millisecond)
		fresh := map[uint32]bool{}
		for _, e := range processList(t) {
			if !known[e.pid] {
				fresh[e.pid] = true
			}
		}
		visible := visibleWindows(fresh)
		ran := waitFile(marker, 20*time.Second)
		t.Logf("%s: new processes=%d, visible windows=%d, command ran=%v", tc.name, len(fresh), visible, ran)
		if (visible > 0) != tc.wantVisible {
			t.Errorf("%s: %d visible windows, want %v", tc.name, visible, tc.wantVisible)
		}
		if !ran {
			t.Errorf("%s: the command did not run", tc.name)
		}
	}
}

// shellExecute launches exe with args the way Explorer launches a Run-key
// entry.
func shellExecute(t *testing.T, exe string, args []string, cwd string) {
	t.Helper()
	verb, _ := windows.UTF16PtrFromString("open")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString(windows.ComposeCommandLine(args))
	dir, _ := windows.UTF16PtrFromString(cwd)
	if err := windows.ShellExecute(0, verb, file, params, dir, windows.SW_SHOWNORMAL); err != nil {
		t.Fatalf("ShellExecute %s: %v", exe, err)
	}
}

// waitFile waits for path to appear.
func waitFile(path string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(path); err == nil {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestEncodingMatrix records what bytes each Windows shell puts on a pipe
// on this machine, per shell, per code page setting and per output source.
// The local decoder's strategy (UTF-8 first, then the system code page) has
// to hold for every cell that Tailpaw can produce.
func TestEncodingMatrix(t *testing.T) {
	spikeEnabled(t, "starts PowerShell a dozen times")
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Nls\CodePage`, registry.QUERY_VALUE); err == nil {
		oem, _, _ := k.GetStringValue("OEMCP")
		ansi, _, _ := k.GetStringValue("ACP")
		k.Close()
		t.Logf("system code pages: OEM=%s ANSI=%s", oem, ansi)
	}

	gb := simplifiedchinese.GB18030.NewDecoder()
	describe := func(b []byte) string {
		if len(b) == 0 {
			return "(empty)"
		}
		kind := "gb18030"
		if utf8.Valid(b) {
			kind = "utf-8"
		}
		replaced := bytes.Contains(b, []byte("\xef\xbf\xbd")) // U+FFFD
		text := b
		if kind != "utf-8" {
			text, _ = gb.Bytes(b)
		}
		s := strings.TrimSpace(strings.ReplaceAll(string(text), "\r", ""))
		if r := []rune(s); len(r) > 110 {
			s = string(r[:110]) + "…"
		}
		return fmt.Sprintf("%d bytes, %s, U+FFFD=%v | %s", len(b), kind, replaced, strings.ReplaceAll(s, "\n", " / "))
	}
	run := func(label string, args ...string) {
		p, err := Start(Options{Args: args, NoWindow: true})
		if err != nil {
			t.Logf("%s: Start: %v", label, err)
			return
		}
		out, errOut, err := drain(p)
		code, _ := p.Wait()
		p.Close()
		if err != nil {
			t.Logf("%s: reading output: %v", label, err)
		}
		t.Logf("%-46s exit=%d | stdout: %s", label, code, describe(out))
		if len(errOut) > 0 {
			t.Logf("%-46s        | stderr: %s", label, describe(errOut))
		}
	}

	preludes := []struct{ name, ps string }{
		{"system", ""},
		{"utf8", "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [System.Text.UTF8Encoding]::new($false); "},
	}
	commands := []struct{ name, ps string }{
		{"ps-string", "Write-Output ([string][char]0x4E2D + [char]0x6587)"},
		{"native-ping", "ping.exe -n 1 127.0.0.1"},
		{"native-ipconfig", "ipconfig.exe | Select-Object -First 6"},
	}
	shells := []struct{ name, exe string }{
		{"powershell 5.1", filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")},
		{"pwsh 7", "pwsh.exe"},
	}
	for _, sh := range shells {
		if _, err := os.Stat(sh.exe); err != nil {
			if _, err := exec.LookPath(sh.exe); err != nil {
				t.Logf("%s is not installed; skipped", sh.name)
				continue
			}
		}
		for _, pre := range preludes {
			for _, cmd := range commands {
				run(fmt.Sprintf("%s | %-6s | %s", sh.name, pre.name, cmd.name),
					sh.exe, "-NoProfile", "-NonInteractive", "-Command", pre.ps+cmd.ps)
			}
		}
	}

	for _, c := range []struct{ name, script string }{
		{"cmd | system | native ipconfig", "ipconfig | findstr IPv4"},
		{"cmd | chcp 65001 | native ipconfig", "chcp 65001>nul & ipconfig | findstr IPv4"},
		{"cmd | system | echo Chinese", "echo 中文输出"},
		{"cmd | chcp 65001 | echo Chinese", "chcp 65001>nul & echo 中文输出"},
	} {
		run(c.name, "cmd.exe", "/d", "/c", c.script)
	}
}
