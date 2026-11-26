package agentinstall

import (
	"fmt"
	"strings"
)

// doctorLinux goes through what keeps an agent from starting by itself or
// from being reached, in the order a person would fix them.
func (s *session) doctorLinux() ([]Finding, error) {
	var f []Finding
	f = append(f, s.linuxStartFindings()...)
	f = append(f, s.linuxRunningFindings()...)
	if n := s.linuxLingerFinding(); n != nil {
		f = append(f, *n)
	}
	f = append(f, s.linuxFirewallFindings()...)
	return f, nil
}

// linuxStartFindings is about the unit: enabled, pointing at this tailpaw,
// and not duplicated in the other manager.
func (s *session) linuxStartFindings() []Finding {
	o := s.inst.opts
	installFix, starts := "tailpaw agent install", "login"
	if o.Mode == ModeService {
		installFix, starts = "sudo tailpaw agent install (service mode)", "boot"
	}
	unit := describeManager(o.Mode)
	out, err := s.query("systemctl", o.systemctlArgs("is-enabled", unitName)...)
	if err != nil {
		title, detail, fix := unitNotEnabled(out, o.Mode)
		if fix == "" {
			fix = installFix
		}
		return []Finding{errf(title, detail, fix)}
	}
	var f []Finding
	if exe := s.unitExe(o.unitPath(s.inst.homeDir)); exe != "" && exe != o.Exe {
		f = append(f, warnf("The unit starts another tailpaw",
			fmt.Sprintf("The %s runs `%s`, but this tailpaw is `%s`. Installing again points the unit at this one.", unit, exe, o.Exe), installFix))
	} else {
		f = append(f, okf("Tailpaw starts at every "+starts,
			fmt.Sprintf("The %s is enabled (%s).", unit, firstLine(out))))
	}
	// The other manager is where a reinstall in the other mode leaves a
	// second agent behind.
	other := o
	other.Mode = ModeService
	if o.Mode == ModeService {
		other.Mode = ModeUser
	}
	otherOut, otherErr := s.query("systemctl", other.systemctlArgs("is-enabled", unitName)...)
	if otherErr == nil {
		stop := "sudo systemctl disable --now " + unitName
		if other.Mode == ModeUser {
			stop = "systemctl --user disable --now " + unitName
		}
		f = append(f, warnf("Both a user unit and a system unit are enabled",
			fmt.Sprintf("The %s is enabled as well (%s). Two agents start, and they compete for the same ports.", describeManager(other.Mode), firstLine(otherOut)),
			"Keep one: "+stop))
	}
	return f
}

// unitNotEnabled turns what systemctl printed instead of "enabled" into
// the finding: what is wrong, in a person's words, and what to do. An
// empty fix leaves the obvious one, installing, to the caller.
func unitNotEnabled(out string, mode Mode) (title, detail, fix string) {
	out = firstLine(out)
	low := strings.ToLower(out)
	said := " systemctl said: " + out
	switch {
	case strings.Contains(out, "not been booted with systemd"):
		return "This machine does not run systemd",
			"Nothing starts the agent at boot. Start it some other way, for example from a shell profile or a cron @reboot entry." + said,
			"Without systemd there is nothing to install: start the agent from a shell profile or a cron @reboot entry instead."
	case strings.Contains(low, "bus") || strings.Contains(low, "medium") || strings.Contains(low, "host is down"):
		return "Cannot reach systemd's user manager",
			"The session has no user bus, which is what systemctl --user talks to. A desktop session has one; an SSH login has one only with pam_systemd; a shell opened with sudo -u has none." + said,
			"Run tailpaw agent install and tailpaw agent doctor in the user's own session, where systemd's user manager is reachable."
	case strings.Contains(low, "masked"):
		return "The unit is masked", "systemd refuses to start a masked unit, whatever else is true of it.", systemctlPrefix(mode) + "unmask " + unitName
	case strings.Contains(low, "could not be found") || strings.Contains(low, "not-found") || strings.Contains(low, "no such file"):
		return "There is no tailpaw unit", "Nothing starts the agent: systemd has no tailpaw.service to start.", ""
	case out == "":
		return "Tailpaw does not start by itself", "systemctl did not say why the unit is not enabled.", ""
	}
	return "Tailpaw does not start by itself",
		fmt.Sprintf("The unit is %s, which systemd does not start by itself.", out), ""
}

// systemctlPrefix is how a person types systemctl for the mode's manager.
func systemctlPrefix(mode Mode) string {
	if mode == ModeService {
		return "sudo systemctl "
	}
	return "systemctl --user "
}

// cannotAsk is the finding for a manager that cannot be asked at all, as
// opposed to one that answered, and whether that is what happened.
func cannotAsk(out string, mode Mode) (Finding, bool) {
	title, detail, fix := unitNotEnabled(out, mode)
	if title != "Cannot reach systemd's user manager" && title != "This machine does not run systemd" {
		return Finding{}, false
	}
	return errf(title, detail, fix), true
}

// linuxRunningFindings is about whether there is an agent to reach, and
// on which ports.
func (s *session) linuxRunningFindings() []Finding {
	o := s.inst.opts
	if st, reachable := s.agentStatus(); reachable {
		f := []Finding{okf("The agent is running", describeAgent(st))}
		if port, ok := agentPort(st.SSHAddr); ok && port != o.SSHPort {
			f = append(f, warnf("The agent listens on another port than this install expects",
				fmt.Sprintf("Direct SSH answers on TCP %d; this install is set to %s.", port, o.ports()),
				"Start the agent on port "+fmt.Sprint(o.SSHPort)+", or install again with the port it uses."))
		}
		return f
	}
	state, err := s.query("systemctl", o.systemctlArgs("is-active", unitName)...)
	state = firstLine(state)
	tcp, tcpKnown := s.linuxPorts("-ltn")
	switch {
	case err == nil && s.controlDenied():
		// systemd has the unit up, and the agent answers nobody who
		// cannot read its data directory: a service's belongs to the
		// account it runs as.
		f := []Finding{warnf("The unit is active, but the agent is not this account's to ask",
			fmt.Sprintf("systemd reports the unit %s, and the agent's endpoint is in %s, which this process may not read. An agent installed as a service runs as the account of its unit (User=), root by default; what it reports is in the journal: sudo journalctl -u %s.",
				state, s.dataDir(), unitName),
			s.deniedFix())}
		return append(f, s.linuxPortsFindings(tcp, tcpKnown)...)
	case err == nil:
		// systemd says the unit is up, so the agent runs under another
		// account or with another data directory.
		f := []Finding{warnf("The unit is active, but the agent does not answer",
			fmt.Sprintf("systemd reports the unit %s, yet nothing answers the control channel in %s.", state, s.dataDir()),
			"Ask it directly: tailpaw agent status --data-dir <its data directory>")}
		return append(f, s.linuxPortsFindings(tcp, tcpKnown)...)
	case tcpKnown && tcp[o.SSHPort]:
		f := []Finding{unreachableFinding(s.dataDir(), o.SSHPort)}
		return append(f, s.linuxPortsFindings(tcp, tcpKnown)...)
	}
	if finding, yes := cannotAsk(state, o.Mode); yes {
		return []Finding{finding}
	}
	evidence := fmt.Sprintf("systemd reports the unit %s.", state)
	if strings.Contains(strings.ToLower(state), "failed") {
		evidence += " Read why: " + s.journalCommand()
	}
	// Nothing is running, which the finding says; that its ports are not
	// bound is the same fact, not another finding.
	return []Finding{s.notRunningFinding(evidence, s.unitEnabled())}
}

// unitEnabled reports whether systemd starts the unit by itself.
func (s *session) unitEnabled() bool {
	_, err := s.query("systemctl", s.inst.opts.systemctlArgs("is-enabled", unitName)...)
	return err == nil
}

// journalCommand is where systemd's log of the unit is read.
func (s *session) journalCommand() string {
	if s.inst.opts.Mode == ModeService {
		return "journalctl -u " + unitName
	}
	return "journalctl --user -u " + unitName
}

// linuxPortsFindings names the ports nothing is bound to.
func (s *session) linuxPortsFindings(tcp map[int]bool, tcpKnown bool) []Finding {
	o := s.inst.opts
	udp, udpKnown := s.linuxPorts("-lun")
	f := portsFindings("TCP", tcp, tcpKnown, o.portList())
	return append(f, portsFindings("UDP", udp, udpKnown, o.portList())...)
}

// linuxPorts lists the ports bound on a real interface, not the loopback
// one. ss is iproute2's; every systemd machine has it.
func (s *session) linuxPorts(flag string) (map[int]bool, bool) {
	out, err := s.query("ss", flag)
	if err != nil {
		return nil, false
	}
	return parseSS(out), true
}

// parseSS lists the ports in an `ss -ltn` or `ss -lun` output. Only the
// data lines are read, by their first word, which leaves the heading
// behind whether or not iproute2 translated it.
func parseSS(out string) map[int]bool {
	ports := map[int]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || (f[0] != "LISTEN" && f[0] != "UNCONN") {
			continue
		}
		host, port, ok := hostPort(f[3])
		if !ok || isLoopback(host) || host == "*" {
			continue
		}
		ports[port] = true
	}
	return ports
}

// linuxLingerFinding is about whether the user's units outlive the login.
func (s *session) linuxLingerFinding() *Finding {
	o := s.inst.opts
	if o.Mode != ModeUser {
		return nil
	}
	enable := fmt.Sprintf("sudo loginctl enable-linger %s", s.inst.user)
	out, err := s.query("loginctl", "show-user", s.inst.user, "-p", "Linger")
	switch {
	case err == nil && strings.Contains(out, "Linger=yes"):
		return &Finding{
			Severity: SeverityOK, Title: "The agent keeps running after logout",
			Detail: fmt.Sprintf("Lingering is on for %s: systemd keeps the user's units running with nobody logged in.", s.inst.user),
		}
	case err == nil && strings.Contains(out, "Linger=no"):
		return &Finding{
			Severity: SeverityWarn, Title: "The agent stops when you log out",
			Detail: fmt.Sprintf("Lingering is off for %s, so systemd stops the user's units at logout. Other devices cannot reach this one until someone logs in again.", s.inst.user),
			Fix:    enable,
		}
	case isNotFound(err):
		return nil
	}
	return &Finding{
		Severity: SeverityWarn, Title: "Could not tell whether the agent survives logout",
		Detail: "loginctl did not answer: " + firstLine(out),
		Fix:    enable,
	}
}

// linuxFirewall is what a Linux firewall manager said about itself.
type linuxFirewall struct {
	// active says a manager is running whose rules may keep the LAN out.
	active bool
	// manager is the active one: ufw or firewalld.
	manager string
	// fix is what lets the agent's ports through that manager.
	fix string
	// unknown is why nothing could be told, when nothing could.
	unknown string
}

// linuxFirewall asks the managers a desktop or a server usually has. A
// firewall is a policy here, not a set of rules to make, so nothing is
// changed: Doctor names the commands for the one it finds.
func (s *session) linuxFirewall() linuxFirewall {
	o := s.inst.opts
	ufwFix := fmt.Sprintf("sudo ufw allow %s/tcp && sudo ufw allow %s/udp", o.ufwPorts(), o.ufwPorts())
	firewalldFix := fmt.Sprintf("sudo firewall-cmd --permanent --add-port=%s/tcp --add-port=%s/udp && sudo firewall-cmd --reload", o.ports(), o.ports())
	out, err := s.query("firewall-cmd", "--state")
	switch {
	case err == nil:
		if strings.Contains(strings.ToLower(out), "running") && !strings.Contains(strings.ToLower(out), "not running") {
			return linuxFirewall{active: true, manager: "firewalld", fix: firewalldFix}
		}
		return linuxFirewall{}
	case isNotFound(err):
		// Not installed; ufw may still be.
	case strings.Contains(strings.ToLower(out), "not running"):
		// Installed and stopped, which it reports with a failure.
		return linuxFirewall{}
	default:
		return linuxFirewall{unknown: "firewall-cmd did not say (" + firstLine(out) + ")"}
	}
	out, err = s.query("ufw", "status")
	switch {
	case err == nil && strings.Contains(strings.ToLower(out), "status: active"):
		return linuxFirewall{active: true, manager: "ufw", fix: ufwFix}
	case err == nil || isNotFound(err):
		return linuxFirewall{}
	}
	return linuxFirewall{unknown: "ufw did not say, because it only answers root (" + firstLine(out) + ")"}
}

// linuxFirewallFindings is about a firewall keeping the ports closed.
func (s *session) linuxFirewallFindings() []Finding {
	o := s.inst.opts
	fw := s.linuxFirewall()
	switch {
	case fw.active:
		return []Finding{warnf("The firewall may keep the LAN out ("+fw.manager+")",
			fmt.Sprintf("%s is running. Unless it lets TCP and UDP %s in, other devices cannot discover or reach this one.", fw.manager, o.ports()),
			fw.fix)}
	case fw.unknown != "":
		return []Finding{warnf("Could not tell whether a firewall is in the way", fw.unknown+".",
			fmt.Sprintf("Run it as root: sudo ufw status. If ufw is active: sudo ufw allow %s/tcp && sudo ufw allow %s/udp", o.ufwPorts(), o.ufwPorts()))}
	}
	return []Finding{okf("No firewall manager is in the way",
		"Neither ufw nor firewalld is active. Rules written by hand with iptables or nftables are not checked.")}
}
