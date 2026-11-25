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
		powerShell := []string{"-NoLogo", "-NoProfile", "-NonInteractive",
			"-ExecutionPolicy", "Bypass", "-OutputFormat", "Text"}
		encoded := encodeUTF16LE(powerShellScript(spec))
		if spec.UTF8 && spec.Stdin {
			// What a command reads on its stdin is decoded in the console's
			// input code page, and PowerShell reads that page once, when it
			// starts: by default it is the system's, and setting it from
			// inside the command is too late. So for a command that is to
			// read UTF-8, cmd sets the page first and starts PowerShell on
			// the same console. Measured on Windows 11 with PowerShell 7
			// and Windows PowerShell 5.1: set before the start, UTF-8 text
			// is read as sent; set first thing inside the command, in
			// either of three ways, it is read in the system's page.
			if err := prepareUTF8Input(opts, path, powerShell, encoded); err != nil {
				return err
			}
			opts.NoWindow = true
			return nil
		}
		opts.Args = append([]string{path}, append(powerShell, "-EncodedCommand", encoded)...)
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

// cmdLineMax is what cmd takes on its command line, switches and all:
// 8191 characters, measured on Windows 11 as a line of 8007 accepted and
// one of 8271 refused as too long.
const cmdLineMax = 8000

// scriptEnv carries, past cmd's limit, the command to the PowerShell
// behind cmd. The bootstrap removes the variable before the command runs,
// so the command does not see it.
const scriptEnv = "TAILPAW_SCRIPT"

// scriptEnvMax is the longest value Windows takes in an environment
// variable. A command at the protocol's limit of 8 KiB is some 22,000
// characters once encoded.
const scriptEnvMax = 32000

// utf8InputBootstrap is the script the PowerShell behind cmd is started
// with when the command is too long for cmd's command line: the command
// itself out of scriptEnv, with the standard input behind its $input.
//
// Only the command of the command line has the standard input behind its
// $input; a script block invoked from inside it has an $input of its own,
// an empty one. So the command's first statement binds $input to the one
// the bootstrap took hold of. Piping the input into the command would do
// as well, and reads all of it before the command starts, which holds up a
// command that writes before it reads: measured, "before" then waits for
// the end of the input. The bootstrap is short enough for cmd's command
// line, encoded.
//
// Nothing of the bootstrap's is to be seen from the command, which would
// not see it on the command line: its own variables are private, which a
// child scope does not inherit, and the input goes in as a parameter that
// the command's first statement removes.
const utf8InputBootstrap = "$private:s = [System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String($env:" + scriptEnv + "))\n" +
	"Remove-Item Env:" + scriptEnv + "\n" +
	"& ([scriptblock]::Create('param($__tailpawIn) $input = $__tailpawIn; Remove-Variable __tailpawIn' + [char]10 + $private:s)) $input\n"

// prepareUTF8Input sets opts to start PowerShell at path with args on the
// console cmd has just switched to code page 65001, so that the command
// reads its stdin as UTF-8. encoded is the command, as -EncodedCommand
// takes it. cmd is the main process then, and its exit status is that of
// the last command it ran, the PowerShell.
//
// The command goes on cmd's command line while it fits. PowerShell is then
// the command of the command line, as it is without all this, and what
// becomes of its standard input is what it always was: a command that
// leaves it alone ends at once, one that reads a line of it and stops ends
// too, and only one that has touched $input without coming to its end
// waits for that end, which is PowerShell's own doing. Past cmd's limit
// the command travels in scriptEnv, and the price is the last of those
// three: the bootstrap has to take hold of the input to hand it over, and
// PowerShell then reads it to the end before it exits, whatever the command
// did, until `tailpaw write --close`.
func prepareUTF8Input(opts *winproc.Options, path string, args []string, encoded string) error {
	if len(encoded) > scriptEnvMax {
		return fmt.Errorf("shellrun: the command is %d characters encoded, over the %d that fit next to UTF-8 input: shorten it", len(encoded), scriptEnvMax)
	}
	cmd, err := exec.LookPath("cmd.exe")
	if err != nil {
		return errNoShell
	}
	chcp := filepath.Join(os.Getenv("SystemRoot"), "System32", "chcp.com")
	if os.Getenv("SystemRoot") == "" || !regularFile(chcp) {
		chcp = "chcp.com"
	}
	// /d skips autorun. With /s, cmd keeps every quote of what follows /c
	// but the first and the last: the rest is the command line as cmd
	// itself reads it, where `"` + path + `"`, not an escaped form, is
	// how a program with a space in its path is written.
	powerShell := strings.Join(quotedWindows(path, args...), " ") + " -EncodedCommand "
	if len(encoded) <= cmdLineMax-len(powerShell)-len(cmd)-len(chcp)-32 {
		opts.CommandLine = cmd + ` /d /s /c "` + chcp + ` 65001>NUL & ` + powerShell + encoded + `"`
		return nil
	}
	opts.CommandLine = cmd + ` /d /s /c "` + chcp + ` 65001>NUL & ` + powerShell + encodeUTF16LE(utf8InputBootstrap) + `"`
	opts.Env = append(opts.Env, scriptEnv+"="+encoded)
	return nil
}

// quotedWindows is a program and its arguments as cmd reads them: the
// program in quotes when it has a space in it. The arguments are the
// switches above, which have neither spaces nor quotes.
func quotedWindows(program string, args ...string) []string {
	out := make([]string, 0, len(args)+1)
	if strings.Contains(program, " ") {
		program = `"` + program + `"`
	}
	return append(append(out, program), args...)
}
