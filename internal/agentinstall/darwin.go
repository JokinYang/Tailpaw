package agentinstall

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"
)

// The macOS side is a launchd job: a LaunchAgent in the user's desktop
// session, or a LaunchDaemon of the system's. The application firewall
// works per program, as Windows' does, and is off unless someone turned it
// on; its rules are made when there is an administrator to make them.

const (
	// launchdLabel is what launchd calls the job, in either domain.
	launchdLabel   = "com.tailpaw.agent"
	plistFile      = launchdLabel + ".plist"
	userAgentsDir  = "Library/LaunchAgents"
	systemPlistDir = "/Library/LaunchDaemons"
	// userLogFile takes what the user's agent reports, under the home
	// directory. The directory is there on every Mac, which matters:
	// launchd does not start a job whose log it cannot open.
	userLogFile = "Library/Logs/tailpaw-agent.log"
	// darwinServiceDataDir is ServiceDataDir on macOS, where the system's
	// own daemons keep theirs. The installer makes it.
	darwinServiceDataDir = "/var/db/tailpaw"
	// socketfilterfw is the application firewall's command line. It is on
	// no PATH.
	socketfilterfw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
	// unloadWait is how long a job that was told to go may take. launchd
	// kills one that has not gone after five seconds.
	unloadWait = 15 * time.Second
)

// plistPath is where the job's property list goes for the mode.
func (o Options) plistPath(home string) string {
	if o.Mode == ModeService {
		return path.Join(systemPlistDir, plistFile)
	}
	return path.Join(home, userAgentsDir, plistFile)
}

// inMode is o for the other questions about the same install: what it
// would be in mode.
func (o Options) inMode(mode Mode) Options {
	o.Mode = mode
	return o
}

// launchdDomain is the domain the mode's job lives in: the user's desktop
// session, or the system.
func (i *Installer) launchdDomain(mode Mode) string {
	if mode == ModeService {
		return "system"
	}
	return fmt.Sprintf("gui/%d", i.uid)
}

// launchdTarget is the job's full name.
func (i *Installer) launchdTarget(mode Mode) string {
	return i.launchdDomain(mode) + "/" + launchdLabel
}

// darwinLog is the file the mode's agent reports to.
func (i *Installer) darwinLog(mode Mode) string {
	if mode == ModeService {
		return path.Join(i.opts.inMode(mode).serviceDataDir("darwin"), agentLogFile)
	}
	return path.Join(i.homeDir, userLogFile)
}

// darwinPlist is the job's property list. The PATH is baked in, because
// launchd's own is four system directories and the agent runs tools for its
// clients. KeepAlive brings the agent back when it dies, and leaves a clean
// stop stopped. ProcessType keeps macOS from slowing down what clients run,
// as it does background jobs.
func darwinPlist(o Options, pathEnv, log string) string {
	var b strings.Builder
	str := func(s string) string {
		var esc strings.Builder
		xml.EscapeText(&esc, []byte(s)) //nolint:errcheck // a Builder takes everything
		return "<string>" + esc.String() + "</string>"
	}
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
`)
	b.WriteString("\t<key>Label</key>\n\t" + str(launchdLabel) + "\n")
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, a := range append([]string{o.Exe}, runArgsFor(o, "darwin")...) {
		b.WriteString("\t\t" + str(a) + "\n")
	}
	b.WriteString("\t</array>\n")
	if o.Mode == ModeService && o.ServiceUser != "" {
		b.WriteString("\t<key>UserName</key>\n\t" + str(o.ServiceUser) + "\n")
	}
	b.WriteString("\t<key>EnvironmentVariables</key>\n\t<dict>\n\t\t<key>PATH</key>\n\t\t" + str(pathEnv) + "\n\t</dict>\n")
	b.WriteString("\t<key>RunAtLoad</key>\n\t<true/>\n")
	b.WriteString("\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>\n")
	b.WriteString("\t<key>ProcessType</key>\n\t<string>Interactive</string>\n")
	b.WriteString("\t<key>StandardOutPath</key>\n\t" + str(log) + "\n")
	b.WriteString("\t<key>StandardErrorPath</key>\n\t" + str(log) + "\n")
	b.WriteString("</dict>\n</plist>\n")
	return b.String()
}

// plistExe is the program a property list starts, empty when there is no
// such file or it names none.
func (s *session) plistExe(target string) string {
	data, err := s.inst.fs.readFile(target)
	if err != nil {
		return ""
	}
	dec := xml.NewDecoder(strings.NewReader(string(data)))
	var text string
	inArgs := false
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		switch tok := tok.(type) {
		case xml.StartElement:
			text = ""
		case xml.CharData:
			text += string(tok)
		case xml.EndElement:
			switch {
			case tok.Name.Local == "key":
				inArgs = text == "ProgramArguments"
			case tok.Name.Local == "string" && inArgs:
				return text
			}
		}
	}
}

// launchdJob is a job as launchd describes it.
type launchdJob struct {
	loaded  bool
	running bool
	// state is launchd's word for it, with the last exit code when there
	// was one.
	state string
}

// launchdJob asks launchd about the mode's job. It needs no administrator,
// in either domain.
func (s *session) launchdJob(mode Mode) launchdJob {
	out, err := s.query("launchctl", "print", s.inst.launchdTarget(mode))
	if err != nil {
		return launchdJob{}
	}
	j := launchdJob{loaded: true, state: "loaded"}
	for _, line := range strings.Split(out, "\n") {
		// The job's own fields are indented once; what is nested deeper
		// has states of its own.
		if !strings.HasPrefix(line, "\t") || strings.HasPrefix(line, "\t\t") {
			continue
		}
		key, value, ok := strings.Cut(strings.TrimSpace(line), " = ")
		switch {
		case ok && key == "state":
			j.state, j.running = value, value == "running"
		case ok && key == "last exit code" && !j.running && value != "(never exited)":
			j.state += ", last exit code " + value
		}
	}
	return j
}

// launchdDisabled reports whether someone told launchd not to start the
// job, which outlives the job itself.
func (s *session) launchdDisabled(mode Mode) bool {
	out, err := s.query("launchctl", "print-disabled", s.inst.launchdDomain(mode))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(out, "\n") {
		if name, value, ok := strings.Cut(strings.TrimSpace(line), " => "); ok && name == `"`+launchdLabel+`"` {
			return value == "disabled" || value == "true"
		}
	}
	return false
}

// desktopSession reports whether the user is signed in to the desktop,
// which is where a LaunchAgent lives. Over SSH alone there is no such
// domain.
func (s *session) desktopSession() bool {
	_, err := s.query("launchctl", "print", s.inst.launchdDomain(ModeUser))
	return err == nil
}

// exists reports whether there is a file.
func (s *session) exists(target string) bool {
	_, err := s.inst.fs.readFile(target)
	return err == nil || !errors.Is(err, fs.ErrNotExist)
}

// installDarwin writes the property list and has launchd load it, which
// also starts the agent.
func (s *session) installDarwin() (Report, error) {
	in, o := s.inst, s.inst.opts
	if o.Mode == ModeService {
		if err := s.requireElevation("registering the LaunchDaemon"); err != nil {
			return s.rep, err
		}
	} else if !s.dryRun() {
		if elevated, err := s.elevated(); err == nil && elevated {
			return s.rep, errors.New("agentinstall: user mode installs the LaunchAgent for the user who runs it, and this is root; run it as the user who signs in to the desktop, without sudo, or use service mode")
		}
	}
	if o.Mode == ModeService {
		dir := o.serviceDataDir("darwin")
		err := s.step("Make the service's data directory "+dir, CommandLine("mkdir", "-p", "-m", "700", dir), func(*Action) error {
			return in.makeServiceDir(dir)
		})
		if err != nil {
			return s.rep, fmt.Errorf("agentinstall: making %s: %w", dir, err)
		}
	}
	target := o.plistPath(in.homeDir)
	plist := darwinPlist(o, s.pathEnv(), in.darwinLog(o.Mode))
	old, _ := in.fs.readFile(target)
	if err := s.writeUnit(target, plist); err != nil {
		return s.rep, err
	}
	if err := s.loadDarwin(target, string(old) == plist); err != nil {
		return s.rep, err
	}
	s.darwinInstallFirewall()
	if o.Mode == ModeService {
		s.serviceDataNote()
	} else {
		s.note("The agent runs while %s is signed in to the desktop. For a Mac nobody signs in to, use service mode: sudo tailpaw agent install --mode service.", in.user)
		s.note("What the agent reports is in %s.", in.darwinLog(o.Mode))
	}
	return s.rep, nil
}

// loadDarwin brings launchd up to date with the property list at target.
// unchanged says the list is what it was before this install.
func (s *session) loadDarwin(target string, unchanged bool) error {
	in, mode := s.inst, s.inst.opts.Mode
	domain, job := in.launchdDomain(mode), in.launchdTarget(mode)
	starts := "boot"
	if mode == ModeUser {
		starts = "login"
	}
	title := "Start the agent now and at every " + starts
	bootstrap := CommandLine("launchctl", "bootstrap", domain, target)
	if s.dryRun() {
		s.plan(title, bootstrap)
		return nil
	}
	if s.launchdDisabled(mode) {
		if err := s.launchctl("Let launchd start the agent again", "enable", job); err != nil {
			return err
		}
	}
	if s.launchdJob(mode).loaded {
		if unchanged {
			// Left as it is, so that installing twice does not cut off
			// whoever is connected. This only starts one that is stopped.
			if err := s.launchctl(title, "kickstart", job); err != nil {
				return err
			}
			s.rep.Started = true
			return nil
		}
		if err := s.unloadDarwin(mode); err != nil {
			return err
		}
	}
	if mode == ModeUser && !s.desktopSession() {
		s.skip(title, bootstrap, in.user+" is not signed in to the desktop")
		s.note("launchd starts the agent when %s next signs in to the desktop.", in.user)
		return nil
	}
	if _, running := s.agentStatus(); running {
		// One started by hand has the data directory and the ports.
		// launchd's would give up over and over until that one ended.
		s.skip(title, bootstrap, "an agent that launchd did not start is running")
		s.note("The agent that is running now was started by hand, and is left alone. launchd starts it from the next %s on. To hand it over now: tailpaw agent stop, then tailpaw agent install again.", starts)
		return nil
	}
	if err := s.launchctl(title, "bootstrap", domain, target); err != nil {
		return err
	}
	s.rep.Started = true
	return nil
}

// plan records a step of a dry run.
func (s *session) plan(title, command string) {
	s.rep.Actions = append(s.rep.Actions, Action{Title: title, Command: command})
}

// unloadDarwin has launchd stop the mode's job and forget it, and returns
// once it has: until then it takes no new one of that name.
func (s *session) unloadDarwin(mode Mode) error {
	if err := s.launchctl("Stop the agent", "bootout", s.inst.launchdTarget(mode)); err != nil {
		return err
	}
	for deadline := time.Now().Add(unloadWait); s.launchdJob(mode).loaded; {
		if time.Now().After(deadline) {
			return fmt.Errorf("agentinstall: launchd still has %s %v after it was told to unload it", s.inst.launchdTarget(mode), unloadWait)
		}
		select {
		case <-time.After(100 * time.Millisecond):
		case <-s.ctx.Done():
			return s.ctx.Err()
		}
	}
	return nil
}

// launchctl runs launchctl and turns a failure into an error that says what
// was run and what came back.
func (s *session) launchctl(title string, args ...string) error {
	out, err := s.run(title, "launchctl", args...)
	if err != nil {
		return fmt.Errorf("agentinstall: %s: %w: %s", CommandLine("launchctl", args...), err, firstLine(out))
	}
	return nil
}

// uninstallDarwin removes the job in both domains: which one it was
// installed in is easy to have forgotten. Each belongs to whoever may
// change it, the user's to the user and the system's to root.
func (s *session) uninstallDarwin() (Report, error) {
	in, o := s.inst, s.inst.opts
	root := false
	if yes, err := s.elevated(); err == nil {
		root = yes
	}
	userPlist, systemPlist := o.inMode(ModeUser).plistPath(in.homeDir), o.inMode(ModeService).plistPath("")
	if !root || s.dryRun() {
		if err := s.removeDarwin(ModeUser, userPlist); err != nil {
			return s.rep, err
		}
	} else if in.homeDir != "" && s.exists(userPlist) {
		s.note("There is a LaunchAgent as well, %s, which is its user's to remove: tailpaw agent uninstall, without sudo.", userPlist)
	}
	if s.exists(systemPlist) || s.launchdJob(ModeService).loaded {
		if !root && !s.dryRun() {
			return s.rep, fmt.Errorf("%w: the agent is also installed as a system service, %s; remove it with: sudo tailpaw agent uninstall", ErrNotElevated, systemPlist)
		}
		if err := s.removeDarwin(ModeService, systemPlist); err != nil {
			return s.rep, err
		}
		s.note("A system service keeps its data in %s unless it was told otherwise. That is left alone too.", darwinServiceDataDir)
	}
	if out, err := s.query(socketfilterfw, "--listapps"); err == nil && strings.Contains(out, o.Exe) {
		s.darwinFirewallRule("Remove the firewall's entry for tailpaw", root, "--remove", o.Exe)
	}
	return s.rep, nil
}

// removeDarwin takes the mode's job out of launchd and deletes its property
// list.
func (s *session) removeDarwin(mode Mode, target string) error {
	in := s.inst
	bootout := CommandLine("launchctl", "bootout", in.launchdTarget(mode))
	switch {
	case s.dryRun():
		s.plan("Stop the agent if launchd has it", bootout)
	case s.launchdJob(mode).loaded:
		if err := s.unloadDarwin(mode); err != nil {
			return err
		}
	default:
		s.skip("Stop the agent", bootout, "launchd does not have it")
	}
	err := s.step("Remove "+target, "rm '"+target+"'", func(a *Action) error {
		err := in.fs.remove(target)
		if errors.Is(err, fs.ErrNotExist) {
			a.Skipped = "it is not there"
			return nil
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("agentinstall: removing %s: %w", target, err)
	}
	return nil
}

// installedDarwin reports which job is set up, the user's or the system's.
func (s *session) installedDarwin() (Status, error) {
	in, o := s.inst, s.inst.opts
	st := Status{Mode: o.Mode}
	for _, mode := range []Mode{ModeUser, ModeService} {
		target := o.inMode(mode).plistPath(in.homeDir)
		if !s.exists(target) {
			continue
		}
		starts := "login"
		if mode == ModeService {
			starts = "boot"
		}
		job := s.launchdJob(mode)
		st.Mode, st.ServiceRunning, st.Exe = mode, job.running, s.plistExe(target)
		if s.launchdDisabled(mode) {
			st.Details = append(st.Details, fmt.Sprintf("autostart: %s is there, but disabled in launchd", target))
		} else {
			st.Autostart = true
			st.Details = append(st.Details, fmt.Sprintf("autostart: %s, the agent starts at every %s", target, starts))
		}
		if job.loaded {
			st.Details = append(st.Details, "launchd: "+job.state)
		} else {
			st.Details = append(st.Details, "launchd: not loaded")
		}
		break
	}
	if st.Exe == "" {
		st.Details = append(st.Details, "autostart: neither a LaunchAgent nor a LaunchDaemon is there")
	}
	fw := s.darwinFirewall()
	st.FirewallRules = !fw.inTheWay()
	st.Details = append(st.Details, "firewall: "+fw.describe())
	return st, nil
}

// darwinFirewall is what the application firewall said about itself and
// about this tailpaw.
type darwinFirewall struct {
	known    bool // it answered
	on       bool
	blockAll bool
	allowed  bool
	blocked  bool
}

// inTheWay reports whether the firewall may keep the LAN out.
func (f darwinFirewall) inTheWay() bool { return f.on && (f.blockAll || !f.allowed) }

func (f darwinFirewall) describe() string {
	switch {
	case !f.known:
		return "could not tell whether the macOS firewall is on"
	case !f.on:
		return "the macOS firewall is off"
	case f.blockAll:
		return "the macOS firewall blocks all incoming connections"
	case f.blocked:
		return "the macOS firewall blocks tailpaw"
	case f.allowed:
		return "the macOS firewall lets tailpaw in"
	}
	return "the macOS firewall is on and has no entry for tailpaw"
}

// darwinFirewall asks the application firewall, which answers anyone.
func (s *session) darwinFirewall() darwinFirewall {
	out, err := s.query(socketfilterfw, "--getglobalstate")
	if err != nil {
		return darwinFirewall{}
	}
	fw := darwinFirewall{known: true, on: !strings.Contains(out, "State = 0") && !strings.Contains(out, "disabled")}
	if !fw.on {
		return fw
	}
	fw.blockAll = strings.Contains(out, "State = 2")
	if out, err := s.query(socketfilterfw, "--getblockall"); err == nil && strings.Contains(strings.ToLower(out), "enabled") {
		fw.blockAll = true
	}
	// The path is in the answer, and could say anything.
	out, _ = s.query(socketfilterfw, "--getappblocked", s.inst.opts.Exe)
	out = strings.ReplaceAll(out, s.inst.opts.Exe, "")
	fw.allowed, fw.blocked = strings.Contains(out, "permitted"), strings.Contains(out, "blocked")
	return fw
}

// firewallCommand is how a person types a call of the firewall's tool.
func firewallCommand(args ...string) string {
	return "sudo " + CommandLine(socketfilterfw, args...)
}

// darwinInstallFirewall lets tailpaw through the firewall when that is on
// and does not already.
func (s *session) darwinInstallFirewall() {
	if s.dryRun() {
		return // whether it is needed is not part of the plan
	}
	fw := s.darwinFirewall()
	if !fw.inTheWay() {
		return
	}
	s.darwinAllow()
	if fw.blockAll {
		s.note("The macOS firewall blocks all incoming connections, whatever its entries say. Turn that off in System Settings > Network > Firewall > Options.")
	}
}

// darwinAllow adds tailpaw to the firewall's list, as a program that may
// take connections.
func (s *session) darwinAllow() {
	root, _ := s.elevated()
	exe := s.inst.opts.Exe
	if s.darwinFirewallRule("Add tailpaw to the macOS firewall", root, "--add", exe) {
		s.darwinFirewallRule("Let tailpaw take connections through it", root, "--unblockapp", exe)
	}
}

// darwinFirewallRule changes one entry of the firewall, and reports whether
// going on makes sense. That takes root, and an agent runs without the
// entry, so one that could not be changed is a note.
func (s *session) darwinFirewallRule(title string, root bool, args ...string) bool {
	if !root && !s.dryRun() {
		s.skip(title, firewallCommand(args...), "it needs an administrator")
		s.note("To do it: %s", firewallCommand(args...))
		return true
	}
	if out, err := s.run(title, socketfilterfw, args...); err != nil {
		s.note("The macOS firewall could not be changed (%s). Its settings are in System Settings > Network > Firewall.", firstLine(out))
		return false
	}
	return true
}

// firewallDarwin is Installer.Firewall on macOS.
func (s *session) firewallDarwin(remove bool) {
	if !remove {
		s.darwinAllow()
		return
	}
	root, _ := s.elevated()
	s.darwinFirewallRule("Remove the firewall's entry for tailpaw", root, "--remove", s.inst.opts.Exe)
}
