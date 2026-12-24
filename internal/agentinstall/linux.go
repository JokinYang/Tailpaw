package agentinstall

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
)

// The Linux side is a systemd unit, in the user's manager or in the
// system's. There are no firewall rules to make: a Linux firewall is a
// policy, so Doctor names the commands for the manager it finds.

const (
	unitName      = "tailpaw"
	unitFile      = "tailpaw.service"
	userUnitDir   = ".config/systemd/user"
	systemUnitDir = "/etc/systemd/system"
	// defaultPath is what a unit gets when the installing shell had no
	// PATH, which leaves it nothing to run.
	defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

// systemctlArgs is the systemctl command line for the mode's manager.
func (o Options) systemctlArgs(args ...string) []string {
	if o.Mode == ModeUser {
		return append([]string{"--user"}, args...)
	}
	return args
}

// unitPath is where the unit file goes in the mode's manager.
func (o Options) unitPath(home string) string {
	if o.Mode == ModeUser {
		return path.Join(home, userUnitDir, unitFile)
	}
	return path.Join(systemUnitDir, unitFile)
}

// wantedBy is the target the unit is enabled for, and the directory that
// enabling it creates a link in.
func (o Options) wantedBy() string {
	if o.Mode == ModeService {
		return "multi-user.target"
	}
	return "default.target"
}

// linuxUnit is the systemd unit. The PATH is baked in because a unit does
// not inherit the shell's, and the agent runs tools for its clients.
// Restart=on-failure brings the agent back when it dies, and leaves a
// clean stop stopped. The data directory is named unless it is the agent's
// default: a system service has no HOME, so told nothing it would have
// nowhere to find one. Its own is made by systemd, as the service's StateDirectory.
func linuxUnit(o Options, pathEnv string) string {
	var b strings.Builder
	b.WriteString("[Unit]\nDescription=Tailpaw Agent\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\n")
	b.WriteString("ExecStart=" + systemdExec(o.Exe) + " agent run")
	if dir := o.explicitDataDir("linux"); dir != "" {
		b.WriteString(" --data-dir " + systemdExec(dir))
	}
	b.WriteString("\n")
	if o.Mode == ModeService && o.serviceDataDir("linux") == linuxServiceDataDir {
		// systemd makes /var/lib/tailpaw before the agent starts, owned
		// by the service's user: with a User= of its own, the agent could
		// not make it, /var/lib being root's; and root's own would be
		// readable only by root, either way.
		b.WriteString("StateDirectory=tailpaw\nStateDirectoryMode=0700\n")
	}
	if o.Mode == ModeService && o.ServiceUser != "" {
		b.WriteString("User=" + o.ServiceUser + "\n")
	}
	b.WriteString("Restart=on-failure\nRestartSec=3\n")
	b.WriteString("Environment=" + systemdAssignment("PATH", pathEnv) + "\n\n[Install]\n")
	b.WriteString("WantedBy=" + o.wantedBy() + "\n")
	return b.String()
}

// systemdAssignment renders VAR=value for an Environment= line. A space
// would begin another assignment, quotes and backslashes are syntax, and
// % introduces a specifier, so a value with any of those takes the whole
// assignment into quotes, the way systemd's own documentation shows.
func systemdAssignment(name, value string) string {
	if !strings.ContainsAny(value, " \t\"\\%") {
		return name + "=" + value
	}
	return `"` + name + `=` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`).Replace(value) + `"`
}

// systemdExec is the program of an ExecStart line, which systemd takes
// for a path until the first space.
func systemdExec(exe string) string {
	if !strings.ContainsAny(exe, ` "'`) {
		return exe
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(exe) + `"`
}

// installLinux writes the unit, has systemd take note, and enables it.
func (s *session) installLinux() (Report, error) {
	in, o := s.inst, s.inst.opts
	if o.Mode == ModeService {
		if err := s.requireElevation("registering the system unit"); err != nil {
			return s.rep, err
		}
	} else if !s.dryRun() {
		// Root has a user manager of its own, and that one is never the
		// one that starts when somebody signs in to the desktop.
		if elevated, err := s.elevated(); err == nil && elevated {
			return s.rep, errors.New("agentinstall: user mode installs the unit for the user who runs it, and this is root; run it as the user who signs in to the desktop, or use service mode")
		}
	}
	target := o.unitPath(in.homeDir)
	if err := s.writeUnit(target, linuxUnit(o, s.pathEnv())); err != nil {
		return s.rep, err
	}
	if _, err := s.runSystemctl("Have systemd read the units again", "daemon-reload"); err != nil {
		return s.rep, err
	}
	starts := "boot"
	if o.Mode == ModeUser {
		starts = "login"
	}
	if _, err := s.runSystemctl("Start the agent now and at every "+starts, "enable", "--now", unitName); err != nil {
		return s.rep, err
	}
	s.rep.Started = !s.dryRun()
	if o.Mode == ModeService {
		s.serviceDataNote()
	}
	s.lingerNotes()
	return s.rep, nil
}

// pathEnv is the PATH the agent will run with: the one of this shell,
// captured now.
func (s *session) pathEnv() string {
	if p := s.inst.getenv("PATH"); p != "" {
		return p
	}
	return defaultPath
}

// writeUnit writes the unit file, and its directory.
func (s *session) writeUnit(target, unit string) error {
	command := fmt.Sprintf("cat > '%s' <<'EOF'\n%sEOF", target, unit)
	err := s.step("Write the unit "+target, command, func(*Action) error {
		if err := s.inst.fs.mkdirAll(path.Dir(target), 0o755); err != nil {
			return err
		}
		return s.inst.fs.writeFile(target, []byte(unit), 0o644)
	})
	if err != nil {
		return fmt.Errorf("agentinstall: writing %s: %w", target, err)
	}
	return nil
}

// runSystemctl runs systemctl and turns a failure into an error that says
// both what was run and what came back, and why that came back when the
// manager could not be reached at all.
func (s *session) runSystemctl(title string, args ...string) (string, error) {
	args = s.inst.opts.systemctlArgs(args...)
	out, err := s.run(title, "systemctl", args...)
	if err != nil {
		wrapped := fmt.Errorf("agentinstall: %s: %w: %s", CommandLine("systemctl", args...), err, firstLine(out))
		if f, yes := cannotAsk(out, s.inst.opts.Mode); yes {
			wrapped = fmt.Errorf("%w\n%s", wrapped, f.Detail)
		}
		return out, wrapped
	}
	return out, nil
}

// query runs a command for what it says, without recording it: asking is
// not doing.
func (s *session) query(name string, args ...string) (string, error) {
	return s.inst.runner.Run(s.ctx, name, args...)
}

// lingerNotes is about what keeps a user unit running once the user has
// logged out: nothing does, unless lingering is on for the user. Turning
// it on needs root, so it is a note, and a Doctor finding, not a step.
func (s *session) lingerNotes() {
	o := s.inst.opts
	if o.Mode != ModeUser {
		return
	}
	enable := fmt.Sprintf("sudo loginctl enable-linger %s", s.inst.user)
	if s.dryRun() {
		s.note("The agent runs only while %s is logged in, unless lingering is on for the user: %s.", s.inst.user, enable)
		return
	}
	out, _ := s.query("loginctl", "show-user", s.inst.user, "-p", "Linger")
	if strings.Contains(out, "Linger=yes") {
		return
	}
	s.note("The agent stops when %s logs out. To keep it running: %s.", s.inst.user, enable)
}

// uninstallLinux disables the unit, then removes it and the link enabling
// created, so that nothing starts the agent even where systemctl cannot
// be reached.
func (s *session) uninstallLinux() (Report, error) {
	in, o := s.inst, s.inst.opts
	target := o.unitPath(in.homeDir)
	link := path.Join(path.Dir(target), o.wantedBy()+".wants", unitFile)
	reload := Action{Title: "Have systemd read the units again", Command: CommandLine("systemctl", o.systemctlArgs("daemon-reload")...)}
	disable := Action{Title: "Stop the agent and stop starting it", Command: CommandLine("systemctl", o.systemctlArgs("disable", "--now", unitName)...)}
	remove := Action{Title: "Remove the unit " + target, Command: fmt.Sprintf("rm '%s' '%s'", target, link)}
	if s.dryRun() {
		for _, a := range []Action{disable, remove, reload} {
			a.Title += " if present"
			s.record(a)
		}
		return s.rep, nil
	}
	// Failing here is a note, not a failure: with the unit gone, a link
	// left behind starts nothing.
	if out, err := s.run(disable.Title, "systemctl", o.systemctlArgs("disable", "--now", unitName)...); err != nil {
		last := &s.rep.Actions[len(s.rep.Actions)-1]
		last.Err, last.Output, last.Skipped = "", "", "systemd could not be reached ("+firstLine(out)+")"
		s.note("systemctl could not stop or disable the unit (%s); removing it ends the matter anyway.", firstLine(out))
	}
	err := s.step(remove.Title, remove.Command, func(*Action) error {
		if err := in.fs.remove(target); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := in.fs.remove(link); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	})
	if err != nil {
		return s.rep, fmt.Errorf("agentinstall: removing %s: %w", target, err)
	}
	// Having systemd forget the unit is politeness: with the file and the
	// link gone, nothing can start it, so a manager that cannot be reached
	// changes nothing. The step stays in the report, marked as such.
	if out, err := s.run(reload.Title, "systemctl", o.systemctlArgs("daemon-reload")...); err != nil {
		last := &s.rep.Actions[len(s.rep.Actions)-1]
		last.Err, last.Output, last.Skipped = "", "", "systemd could not be reached ("+firstLine(out)+"); with the unit gone that changes nothing"
	}
	return s.rep, nil
}

// installedLinux reports what systemd has: the user's unit or the
// system's, whichever is enabled.
func (s *session) installedLinux() (Status, error) {
	in, o := s.inst, s.inst.opts
	st := Status{Mode: o.Mode}
	unit := func(manager Mode, args ...string) (string, error) {
		managerOpts := o
		managerOpts.Mode = manager
		return s.query("systemctl", managerOpts.systemctlArgs(args...)...)
	}
	for _, manager := range []Mode{ModeUser, ModeService} {
		state, err := unit(manager, "is-enabled", unitName)
		if err != nil {
			continue
		}
		st.Mode, st.Autostart = manager, true
		starts := "login"
		if manager == ModeService {
			starts = "boot"
		}
		st.Details = append(st.Details, fmt.Sprintf("autostart: %s (%s), the agent starts at every %s", firstLine(state), describeManager(manager), starts))
		if out, err := unit(manager, "is-active", unitName); err == nil {
			st.ServiceRunning = true
			st.Details = append(st.Details, "running: "+firstLine(out))
		} else {
			st.Details = append(st.Details, "running: no ("+firstLine(out)+")")
		}
		break
	}
	if !st.Autostart {
		st.Details = append(st.Details, "autostart: neither a user unit nor a system unit is enabled")
	}
	if exe := s.unitExe(o.unitPath(in.homeDir)); exe != "" {
		st.Exe = exe
	}
	// No rules to look for on Linux: the question is whether a firewall
	// is known to be in the way.
	fw := s.linuxFirewall()
	switch {
	case fw.active:
		st.Details = append(st.Details, fmt.Sprintf("firewall: %s is active and may keep the LAN out", fw.manager))
	case fw.unknown != "":
		st.FirewallRules = true
		st.Details = append(st.Details, "firewall: could not tell whether ufw or firewalld is active ("+fw.unknown+"); tailpaw agent doctor says more")
	default:
		st.FirewallRules = true
		st.Details = append(st.Details, "firewall: neither ufw nor firewalld is active")
	}
	return st, nil
}

// unitExe is the program an ExecStart line names, empty when there is no
// such unit.
func (s *session) unitExe(target string) string {
	data, err := s.inst.fs.readFile(target)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "ExecStart="); ok {
			return exeOfCommandLine(rest)
		}
	}
	return ""
}

// describeManager names the systemd manager a unit lives in.
func describeManager(mode Mode) string {
	if mode == ModeService {
		return "system unit /etc/systemd/system/" + unitFile
	}
	return "user unit ~/.config/systemd/user/" + unitFile
}
