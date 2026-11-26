package agentinstall

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// runKeyPath is the registry key whose values start at sign-in, for the
// current user. It is what makes user mode need no administrator.
const runKeyPath = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`

// serviceStartWait is how long a new service gets to convince its manager
// that it is running. The manager drops a process that never talks to it
// after about half a minute.
const serviceStartWait = 35 * time.Second

// netsh is the firewall's command line tool. It is looked up through PATH,
// like every command here.
const netsh = "netsh"

// windowsAutostart is the Run value: the agent, behind a console host that
// shows nothing. The agent needs a console for the children it runs, and a
// plain launch leaves one on the desktop: M0 measured that. --headless is
// undocumented. It worked on M0's Windows 11 and still has to be confirmed
// on Windows 10; the fallback there is a `tailpaw agent start --detach`
// that re-launches the agent without a console. args is what starts the
// agent, quoted where a command line needs it (see runArgs).
func windowsAutostart(exe string, args []string) string {
	return `conhost.exe --headless "` + exe + `" ` + strings.Join(args, " ")
}

// firewallAddArgs is the netsh command that lets the LAN in on one
// protocol. The program is quoted inside its argument, the one form both
// netsh's own parser and the C runtime's agree on; a path with spaces would
// otherwise end the argument early. The source is the local subnet because
// that is where the devices that may debug this one are.
func (o Options) firewallAddArgs(protocol string) []string {
	return []string{"advfirewall", "firewall", "add", "rule",
		"name=" + Name, "dir=in", "action=allow",
		"protocol=" + protocol, "localport=" + o.ports(),
		`program="` + o.Exe + `"`,
		"remoteip=localsubnet", "profile=" + o.FirewallProfile,
	}
}

var (
	firewallDeleteArgs = []string{"advfirewall", "firewall", "delete", "rule", "name=" + Name}
	// verbose adds, among others, the program a rule is for.
	firewallShowArgs = []string{"advfirewall", "firewall", "show", "rule", "name=" + Name, "verbose"}
)

func firewallDeleteAction() Action {
	return Action{Title: "Remove the firewall rules named " + Name, Command: CommandLine(netsh, firewallDeleteArgs...)}
}

// record adds a step that was decided without running anything.
func (s *session) record(a Action) {
	s.rep.Actions = append(s.rep.Actions, a)
}

// installWindows sets up autostart or the service, then the firewall.
func (s *session) installWindows() (Report, error) {
	switch s.inst.opts.Mode {
	case ModeService:
		if err := s.requireElevation("registering the " + Name + " service"); err != nil {
			return s.rep, err
		}
		if err := s.installService(); err != nil {
			return s.rep, err
		}
		s.note("The service runs in session 0 as the SYSTEM account: it sees no desktop, and its environment is not yours. Debugging software with a user interface needs user mode.")
		s.serviceDataNote()
	default:
		if err := s.installAutostart(); err != nil {
			return s.rep, err
		}
		s.note("The agent starts the next time this account signs in. To start it now, run \"%s\" %s.", s.inst.opts.Exe, strings.Join(quotedArgs(s.inst.runArgs()), " "))
	}
	s.installFirewall()
	return s.rep, nil
}

// installAutostart writes the Run value. It is the one thing user mode
// cannot do without.
func (s *session) installAutostart() error {
	value := s.inst.AutostartCommand()
	command := fmt.Sprintf(`reg add "%s" /v %s /t REG_SZ /d "%s" /f`, runKeyPath, Name, strings.ReplaceAll(value, `"`, `\"`))
	err := s.step("Write the autostart entry (HKCU Run)", command, func(*Action) error {
		return s.inst.runKey.Set(Name, value)
	})
	if err != nil {
		return fmt.Errorf("agentinstall: writing the autostart entry: %w", err)
	}
	return nil
}

// installService registers the service, or points an existing one at this
// tailpaw, and starts it.
func (s *session) installService() error {
	in, o := s.inst, s.inst.opts
	if err := s.serviceDataDirectory(); err != nil {
		return fmt.Errorf("agentinstall: %w", err)
	}
	args := in.runArgs()
	cfg := ServiceConfig{
		DisplayName: ServiceDisplayName,
		Description: "Tailpaw Agent: lets enrolled clients debug this device over SSH",
		// The network is up once the other automatic services are.
		DelayedAutoStart: true,
	}
	binPath := strings.ReplaceAll(`"`+o.Exe+`" `+strings.Join(quotedArgs(args), " "), `"`, `\"`)
	st, err := s.serviceStatus()
	if err != nil {
		return fmt.Errorf("agentinstall: asking whether the %s service exists: %w", Name, err)
	}
	if st.Exists {
		err = s.step("Point the "+Name+" service at this tailpaw", fmt.Sprintf(`sc.exe config %s binPath= "%s" start= delayed-auto`, Name, binPath), func(*Action) error {
			return in.services.Reconfig(Name, o.Exe, args, cfg)
		})
	} else {
		err = s.step("Register the "+Name+" service", fmt.Sprintf(`sc.exe create %s binPath= "%s" start= delayed-auto DisplayName= "%s"`, Name, binPath, ServiceDisplayName), func(*Action) error {
			return in.services.Create(Name, o.Exe, args, cfg)
		})
	}
	if err != nil {
		return fmt.Errorf("agentinstall: registering the service: %w", err)
	}
	startTitle, startCommand := "Start the "+Name+" service", "sc.exe start "+Name
	if st.Running {
		s.skip(startTitle, startCommand, "already running")
		return nil
	}
	if s.dryRun() {
		s.note("A %s service that is registered already is pointed at this tailpaw instead of being registered twice.", Name)
	}
	err = s.step(startTitle, startCommand, func(*Action) error { return s.startService() })
	if err != nil {
		return fmt.Errorf("agentinstall: starting the service: %w", err)
	}
	return nil
}

// serviceDataDirectory makes the directory the service keeps its data in
// when it is not there yet, for SYSTEM and the administrators alone. The
// service runs as SYSTEM, and where it is put (ServiceDataDir) is under
// ProgramData, which lets every user read what is below it: the device's
// keys would be every user's to read.
func (s *session) serviceDataDirectory() error {
	dir := s.inst.opts.serviceDataDir(s.inst.goos)
	if dir == "" {
		return nil
	}
	command := fmt.Sprintf(`icacls "%s" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"`, dir)
	if err := s.step("Make the service's data directory "+dir+", for SYSTEM and administrators only", command, func(*Action) error {
		return s.inst.makeServiceDir(dir)
	}); err != nil {
		return fmt.Errorf("making the service's data directory %s: %w", dir, err)
	}
	return nil
}

// startService starts the service and waits until its manager reports it
// running. Running means serving: the agent has the manager told so once
// its listeners are up, and one that dies before then is reported stopped.
// The manager accepts a start long before the process has convinced it,
// and one that never does is given up after half a minute. Convincing it is
// the agent's own job (internal/winsvc): a process the manager started that
// never introduces itself is listed as stopped while it runs on. That is
// what the agent was, before it did.
func (s *session) startService() error {
	if err := s.inst.services.Start(Name); err != nil {
		return err
	}
	deadline := time.Now().Add(serviceStartWait)
	// Stopped is believed once the service has looked so for startSettle.
	// What the manager reports is the last the service told it, and right
	// after the start the new process may not have said anything yet.
	var stoppedSince time.Time
	for {
		st, err := s.inst.services.Status(Name)
		if err != nil {
			return err
		}
		switch {
		case st.Running:
			return nil
		case strings.EqualFold(st.State, "STOPPED"):
			if stoppedSince.IsZero() {
				stoppedSince = time.Now()
			} else if time.Since(stoppedSince) >= startSettle {
				return fmt.Errorf("the service stopped without ever reporting that it runs; %s and the Windows event log (System, source Service Control Manager) say why",
					pathFor("windows", s.inst.dataDir(), agentLogFile))
			}
		default:
			stoppedSince = time.Time{}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the service did not report that it runs within %s", serviceStartWait)
		}
		select {
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// startSettle is how long a service has to look stopped after its start
// before it is believed stopped. A variable, for the tests to shorten.
var startSettle = 2 * time.Second

// installFirewall creates the two inbound rules. That needs an
// administrator, and a user mode install usually has none: the rules are
// skipped with the reason, never an error, because the agent runs without
// them. It just cannot be reached until Windows has asked, and been
// answered Allow access.
func (s *session) installFirewall() {
	o := s.inst.opts
	add := func(protocol string) Action {
		return Action{
			Title:   fmt.Sprintf("Let the LAN reach %s: %s %s", Name, protocol, o.ports()),
			Command: CommandLine(netsh, o.firewallAddArgs(protocol)...),
		}
	}
	pair := []Action{add("TCP"), add("UDP")}
	if s.dryRun() {
		s.record(firewallDeleteAction())
		for _, a := range pair {
			s.record(a)
		}
		s.note("The firewall rules need an administrator prompt. Until they exist, Windows asks the first time the agent listens on a network: choose Allow access. Cancelling makes Windows create rules that block tailpaw.exe instead, and nothing on the LAN can reach this device afterwards.")
		s.publicNetworkHint()
		return
	}
	if elevated, err := s.elevated(); err != nil || !elevated {
		for _, a := range pair {
			s.skip(a.Title, a.Command, "needs an administrator prompt")
		}
		s.note("The firewall rules were not created: Windows Firewall only changes for an administrator. Until \"tailpaw agent install\" is run as administrator once, Windows asks the first time the agent listens on a network. Choose Allow access. Cancelling makes Windows create rules that block tailpaw.exe, and nothing on the LAN can reach this device afterwards; tailpaw agent doctor recognizes that.")
		// Nothing was made here, so what is at stake is the install that
		// is still to come: asked what the networks are, it says on which
		// to ask for other rules than the default ones.
		s.publicNetworkNote(false)
		return
	}
	// The old rules go first, so that installing again with other ports or
	// another profile leaves exactly one pair. There being none is the
	// normal case, and netsh reports it with an error.
	if out, err := s.run(firewallDeleteAction().Title, netsh, firewallDeleteArgs...); err != nil {
		last := &s.rep.Actions[len(s.rep.Actions)-1]
		if isNoRulesMatch(out) {
			last.Err, last.Output, last.Skipped = "", "", "there were none"
		} else {
			s.note("The old firewall rules named %s were not removed (%s); there may be two pairs now.", Name, firstLine(out))
		}
	}
	for i, protocol := range []string{"TCP", "UDP"} {
		if _, err := s.run(pair[i].Title, netsh, o.firewallAddArgs(protocol)...); err != nil {
			s.note("The %s firewall rule was not created: %s traffic from the LAN stays blocked. Rerun \"tailpaw agent install\" as administrator.", protocol, protocol)
		}
	}
	s.publicNetworkNote(true)
}

// publicNetworkNote warns, in a real install, when the machine is on a
// Public network and the rules an install with these settings makes do not
// apply there. Rules for Private and Domain networks do nothing on a Public
// one, and Windows calls a network Public until someone says otherwise, so
// an install with the default profile can replace rules that work on that
// network with ones that do not. It asks the system what the networks are,
// which is why only a real install says it: a dry run consults nothing, and
// says publicNetworkHint instead.
//
// made says whether this install made the rules. After it has, what is
// wrong is there now: devices on that network cannot reach this one. Without
// an administrator nothing was made, and the rules Windows makes when it
// asks and is answered Allow access cover the network it asked about; what
// is wrong then is in the install still to come, which takes those away.
func (s *session) publicNetworkNote(made bool) {
	public := s.publicLeftOut()
	if len(public) == 0 {
		return
	}
	on, profiles := strings.Join(public, ", "), profileWords(s.inst.opts.FirewallProfile)
	if made {
		s.note("This machine is on a Public network right now (%s). The rules apply to %s networks only, so devices on that network cannot discover or reach this one. To let them in as well, still only from the local subnet: run \"tailpaw agent install --firewall-profile %s\" as administrator.",
			on, profiles, FirewallAny)
		return
	}
	s.note("This machine is on a Public network right now (%s). The rules \"tailpaw agent install\" makes with these settings apply to %s networks only, and let nothing in on that network. When it is run as administrator, run it as \"tailpaw agent install --firewall-profile %s\" instead: those rules cover this network as well, still only from the local subnet.",
		on, profiles, FirewallAny)
}

// publicNetworkHint is what can be said about Public networks without
// asking the system anything.
func (s *session) publicNetworkHint() {
	if s.inst.opts.coversProfile("public") {
		return
	}
	s.note("On a Public network these rules let nothing in: Windows calls a network Public until someone says otherwise, and a direct Ethernet cable and a phone hotspot always are. On such a network, install with --firewall-profile %s.", FirewallAny)
}

// uninstallWindows removes everything Install may have set up, whichever
// mode it was. The error is set when something that starts the agent is
// still in place.
func (s *session) uninstallWindows() (Report, error) {
	removeAutostart := Action{
		Title:   "Remove the autostart entry (HKCU Run)",
		Command: fmt.Sprintf(`reg delete "%s" /v %s /f`, runKeyPath, Name),
	}
	stopService := Action{Title: "Stop the " + Name + " service", Command: "sc.exe stop " + Name}
	deleteService := Action{Title: "Delete the " + Name + " service", Command: "sc.exe delete " + Name}
	if s.dryRun() {
		for _, a := range []Action{removeAutostart, stopService, deleteService, firewallDeleteAction()} {
			a.Title += " if present"
			s.record(a)
		}
		s.note("Removing the service and the firewall rules needs an administrator prompt.")
		return s.rep, nil
	}
	var failed error
	if _, exists, err := s.autostartValue(); err != nil || exists {
		err = s.step(removeAutostart.Title, removeAutostart.Command, func(*Action) error {
			return s.inst.runKey.Delete(Name)
		})
		if err != nil {
			failed = errors.Join(failed, fmt.Errorf("agentinstall: removing the autostart entry: %w", err))
		}
	}
	if err := s.removeService(stopService, deleteService); err != nil {
		failed = errors.Join(failed, err)
	}
	s.removeFirewall()
	return s.rep, failed
}

// removeService stops and deletes the service when there is one.
func (s *session) removeService(stop, del Action) error {
	st, err := s.serviceStatus()
	if err != nil {
		return fmt.Errorf("agentinstall: asking about the %s service: %w", Name, err)
	}
	if !st.Exists {
		return nil
	}
	if elevated, err := s.elevated(); err != nil || !elevated {
		s.skip(del.Title, del.Command, "needs an administrator prompt")
		s.note("The %s service is still registered: removing it needs an administrator prompt.", Name)
		return fmt.Errorf("%w: removing the %s service; rerun \"tailpaw agent uninstall\" as administrator", ErrNotElevated, Name)
	}
	if st.Running {
		if err := s.step(stop.Title, stop.Command, func(*Action) error { return s.inst.services.Stop(Name) }); err != nil {
			return fmt.Errorf("agentinstall: stopping the service: %w", err)
		}
	}
	if err := s.step(del.Title, del.Command, func(*Action) error { return s.inst.services.Delete(Name) }); err != nil {
		return fmt.Errorf("agentinstall: deleting the service: %w", err)
	}
	return nil
}

// removeFirewall deletes the rules named Tailpaw. It needs an
// administrator, and leftover rules only let Tailpaw's own traffic in, so
// failing here is a note. A dry run prints the plan and asks nothing,
// neither whether there are rules nor whether they could be removed.
func (s *session) removeFirewall() {
	del := firewallDeleteAction()
	if s.dryRun() {
		del.Title += " if present"
		s.record(del)
		s.note("Removing the firewall rules needs an administrator prompt.")
		return
	}
	if elevated, err := s.elevated(); err != nil || !elevated {
		s.skip(del.Title, del.Command, "needs an administrator prompt")
		if firewall := s.readFirewall(); len(firewall.rules) > 0 {
			s.note("The firewall rules named %s are still there: removing them needs an administrator prompt. They only let %s's own traffic in, so they do no harm.", Name, Name)
		}
		return
	}
	if out, err := s.run(del.Title, netsh, firewallDeleteArgs...); err != nil && !isNoRulesMatch(out) {
		s.note("The firewall rules named %s were not removed (%s).", Name, firstLine(out))
	}
}

// autostartValue reads the Run value through the probe when there is one.
func (s *session) autostartValue() (string, bool, error) {
	if p := s.inst.probes.AutostartValue; p != nil {
		return p(s.ctx)
	}
	return s.inst.runKey.Get(Name)
}

// serviceStatus asks nothing in a dry run: its plan is for a machine
// without the service.
func (s *session) serviceStatus() (ServiceStatus, error) {
	if s.dryRun() {
		return ServiceStatus{}, nil
	}
	return s.inst.serviceStatus(s.ctx)
}

// serviceStatus reports the service's state through the probes where they
// are set, and through the service manager for the rest: the command line
// and the state in the manager's own words.
func (i *Installer) serviceStatus(ctx context.Context) (ServiceStatus, error) {
	p := i.probes
	if p.ServiceExists == nil && p.ServiceRunning == nil {
		return i.services.Status(Name)
	}
	st, backendErr := i.services.Status(Name)
	if p.ServiceExists != nil {
		exists, err := p.ServiceExists(ctx, Name)
		if err != nil {
			return ServiceStatus{}, err
		}
		st.Exists = exists
	}
	if p.ServiceRunning != nil && st.Exists {
		running, err := p.ServiceRunning(ctx, Name)
		if err != nil {
			return ServiceStatus{}, err
		}
		st.Running = running
	}
	if backendErr != nil && (p.ServiceExists == nil || p.ServiceRunning == nil) {
		return ServiceStatus{}, backendErr
	}
	return st, nil
}

// stateWord names a service's state for a person: the manager's own word
// when it gave one.
func stateWord(st ServiceStatus) string {
	if st.Running {
		return "running"
	}
	if st.State != "" {
		return st.State
	}
	return "STOPPED"
}

// installedWindows reports what is set up.
func (s *session) installedWindows() (Status, error) {
	st := Status{Mode: s.inst.opts.Mode}
	value, exists, err := s.autostartValue()
	if err != nil {
		return st, fmt.Errorf("agentinstall: reading the autostart entry: %w", err)
	}
	svc, err := s.inst.serviceStatus(s.ctx)
	if err != nil {
		return st, fmt.Errorf("agentinstall: asking about the %s service: %w", Name, err)
	}
	switch {
	case svc.Exists:
		st.Mode, st.Autostart, st.Exe = ModeService, true, exeOfCommandLine(svc.Command)
		st.ServiceRunning = svc.Running
		st.Details = append(st.Details, fmt.Sprintf("service %s: %s; %s", Name, stateWord(svc), svc.Command))
		if exists {
			st.Details = append(st.Details, "the autostart entry is set as well, so two agents would start")
		}
	case exists:
		st.Mode, st.Autostart, st.Exe = ModeUser, true, exeOfCommandLine(value)
		st.Details = append(st.Details, fmt.Sprintf("autostart: %s\\%s = %s", runKeyPath, Name, value))
		if _, ok := s.agentStatus(); ok {
			st.ServiceRunning = true
		}
	default:
		st.Details = append(st.Details, "autostart: neither the Run entry nor the service is set up")
	}
	firewall := s.readFirewall()
	switch {
	case firewall.unreadable != "":
		st.Details = append(st.Details, "firewall: could not read the rules named "+Name+": "+firewall.unreadable)
	case len(firewall.rules) == 0:
		st.Details = append(st.Details, "firewall: no rules named "+Name)
	default:
		st.FirewallRules = len(firewall.problems) == 0
		detail := fmt.Sprintf("firewall: %d rules named %s, on %s networks", len(firewall.rules), Name, ruleProfiles(firewall.rules))
		if len(firewall.problems) > 0 {
			detail += ", " + strings.Join(firewall.problems, "; ")
		}
		st.Details = append(st.Details, detail)
	}
	if firewall.blocked {
		st.Details = append(st.Details, "firewall: as it stands, the LAN cannot reach the agent")
	}
	return st, nil
}
