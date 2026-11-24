//go:build windows

package shellrun

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"tailpaw/internal/winproc"
)

// The PowerShell lookup order follows tailcat's tailcat_ssh_windows.go.
// Copyright (c) Tailscale Inc & contributors, BSD-3-Clause.

const defaultShell = PowerShell

var errNoShell = errors.New("shellrun: no shell found")

func available() []Info {
	var out []Info
	if path, flavor := findPowerShell(); path != "" {
		out = append(out, Info{Shell: PowerShell, Path: path, Flavor: flavor})
	}
	if path, err := exec.LookPath("cmd.exe"); err == nil {
		out = append(out, Info{Shell: CMD, Path: path})
	}
	return out
}

func findPowerShell() (path, flavor string) {
	if p, err := exec.LookPath("pwsh.exe"); err == nil {
		return p, "PowerShell 7"
	}
	if p := filepath.Join(os.Getenv("ProgramFiles"), "PowerShell", "7", "pwsh.exe"); regularFile(p) {
		return p, "PowerShell 7"
	}
	if p, err := exec.LookPath("powershell.exe"); err == nil {
		return p, "Windows PowerShell"
	}
	if p := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"); regularFile(p) {
		return p, "Windows PowerShell"
	}
	return "", ""
}

func regularFile(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

func prepare(sh Shell, spec Spec, opts *winproc.Options) error {
	switch sh {
	case PowerShell:
		path, _ := findPowerShell()
		if path == "" {
			return errNoShell
		}
		// The script goes in encoded form because it is passed as one
		// argument: encoding it sidesteps every command-line quoting rule.
		// -NonInteractive makes a prompt fail instead of hanging; a
		// command run by a program has nobody to answer one.
		opts.Args = []string{
			path, "-NoLogo", "-NoProfile", "-NonInteractive",
			"-ExecutionPolicy", "Bypass", "-OutputFormat", "Text",
			"-EncodedCommand", encodeUTF16LE(powerShellScript(spec)),
		}
		// Every child runs without a console: the agent has none when it
		// is started at login, and a console child would then flash a
		// window for each command.
		opts.NoWindow = true
	case CMD:
		path, err := exec.LookPath("cmd.exe")
		if err != nil {
			return errNoShell
		}
		// cmd.exe reads its own command line: /d skips autorun, and with
		// /s it strips the outer quotes around the script and keeps every
		// character between them, quotes included. Its exit code is that
		// of the last command it ran.
		opts.CommandLine = path + ` /d /s /c "` + spec.Script + `"`
		opts.NoWindow = true
	default:
		return fmt.Errorf("shellrun: unsupported shell %q on Windows", sh)
	}
	return nil
}

// powerShellScript wraps the command so that the process exits with the
// status of the command's last statement: PowerShell exits 0 on its own
// whatever the script did.
func powerShellScript(spec Spec) string {
	var b strings.Builder
	// The progress bar is drawn with escape sequences that mean nothing on
	// a pipe, and slows loops that write to it.
	b.WriteString("$ProgressPreference = 'SilentlyContinue'\n")
	if spec.UTF8 {
		b.WriteString("[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n")
		b.WriteString("$OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n")
	}
	b.WriteString(spec.Script)
	if !strings.HasSuffix(spec.Script, "\n") {
		b.WriteString("\n")
	}
	// $? is the success of the last statement. $LASTEXITCODE is only set
	// by native programs and keeps its value from earlier ones, so it is
	// consulted only once the statement is known to have failed.
	b.WriteString("if (-not $?) { if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; exit 1 }\n")
	b.WriteString("exit 0\n")
	return b.String()
}

// encodeUTF16LE returns script in the UTF-16LE base64 form that
// PowerShell's -EncodedCommand expects.
func encodeUTF16LE(script string) string {
	units := utf16.Encode([]rune(script))
	buf := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(buf[i*2:], u)
	}
	return base64.StdEncoding.EncodeToString(buf)
}
