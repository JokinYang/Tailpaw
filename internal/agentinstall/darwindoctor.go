package agentinstall

import (
	"fmt"
	"strings"
)

// doctorDarwin goes through what keeps an agent from starting by itself or
// from being reached, in the order a person would fix them.
func (s *session) doctorDarwin() ([]Finding, error) {
	f := s.darwinStartFindings()
	f = append(f, s.darwinRunningFindings()...)
	return append(f, s.darwinFirewallFinding()), nil
}

// describeJob names the mode's job.
func (s *session) describeJob(mode Mode) string {
	kind := "LaunchAgent"
	if mode == ModeService {
		kind = "LaunchDaemon"
	}
	return kind + " " + s.inst.opts.inMode(mode).plistPath(s.inst.homeDir)
}

// darwinSudo is the prefix of a command that changes the mode's job.
func darwinSudo(mode Mode) string {
	if mode == ModeService {
		return "sudo "
	}
	return ""
}

// darwinStartFindings is about the job: there, enabled, loaded, pointing at
// this tailpaw, and not duplicated in the other domain.
func (s *session) darwinStartFindings() []Finding {
	in, o := s.inst, s.inst.opts
	sudo, starts := darwinSudo(o.Mode), "login"
	other := ModeService
	if o.Mode == ModeService {
		starts, other = "boot", ModeUser
	}
	target, job := o.plistPath(in.homeDir), in.launchdTarget(o.Mode)
	otherThere := s.exists(o.inMode(other).plistPath(in.homeDir))
	if !s.exists(target) {
		if otherThere {
			look := "tailpaw agent doctor"
			if other == ModeService {
				look = "sudo tailpaw agent doctor --mode service"
			}
			return []Finding{warnf("Tailpaw is installed in the other mode",
				fmt.Sprintf("There is no %s, but there is a %s.", s.describeJob(o.Mode), s.describeJob(other)), "Examine that one: "+look)}
		}
		return []Finding{errf("Tailpaw does not start by itself",
			fmt.Sprintf("There is no %s.", s.describeJob(o.Mode)), sudo+s.installCommand())}
	}
	var f []Finding
	exe := s.plistExe(target)
	switch {
	case s.launchdDisabled(o.Mode):
		f = append(f, errf("launchd was told not to start Tailpaw",
			fmt.Sprintf("The %s is there, but disabled. That is also what turning it off in System Settings > General > Login Items does.", s.describeJob(o.Mode)),
			sudo+"launchctl enable "+job))
	case exe != o.Exe:
		f = append(f, warnf("launchd starts another tailpaw",
			fmt.Sprintf("The %s runs `%s`, but this tailpaw is `%s`. Installing again points it at this one.", s.describeJob(o.Mode), exe, o.Exe), sudo+s.installCommand()))
	case !s.launchdJob(o.Mode).loaded:
		f = append(f, warnf("launchd has not loaded Tailpaw yet",
			fmt.Sprintf("The %s is there, and takes effect at the next %s.", s.describeJob(o.Mode), starts),
			"To load it now: "+sudo+CommandLine("launchctl", "bootstrap", in.launchdDomain(o.Mode), target)))
	default:
		f = append(f, okf("Tailpaw starts at every "+starts, fmt.Sprintf("The %s is loaded.", s.describeJob(o.Mode))))
	}
	if otherThere {
		f = append(f, warnf("Both a LaunchAgent and a LaunchDaemon are there",
			fmt.Sprintf("There is a %s as well. Two agents start, and they compete for the same ports.", s.describeJob(other)),
			fmt.Sprintf("Keep one: %slaunchctl bootout %s; %srm '%s'", darwinSudo(other), in.launchdTarget(other), darwinSudo(other), o.inMode(other).plistPath(in.homeDir))))
	}
	return f
}

// darwinRunningFindings is about whether there is an agent to reach, and on
// which ports.
func (s *session) darwinRunningFindings() []Finding {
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
	job := s.launchdJob(o.Mode)
	tcp, tcpKnown := s.darwinPorts("tcp")
	switch {
	case job.running && s.controlDenied():
		return append([]Finding{warnf("The agent runs, but is not this account's to ask",
			fmt.Sprintf("launchd reports the job running, and the agent's endpoint is in %s, which this process may not read. A LaunchDaemon runs as root unless it was given another account; what it reports is in %s.", s.dataDir(), s.inst.darwinLog(o.Mode)),
			s.deniedFix())}, s.darwinPortsFindings(tcp, tcpKnown)...)
	case job.running:
		return append([]Finding{warnf("launchd runs the agent, but it does not answer",
			fmt.Sprintf("Nothing answers the control channel in %s. The agent may have been given another data directory, or be starting still.", s.dataDir()),
			"Ask it directly: tailpaw agent status --data-dir <its data directory>")}, s.darwinPortsFindings(tcp, tcpKnown)...)
	case tcpKnown && tcp[o.SSHPort]:
		return append([]Finding{unreachableFinding(s.dataDir(), o.SSHPort)}, s.darwinPortsFindings(tcp, tcpKnown)...)
	}
	evidence := "launchd does not have the job loaded."
	if job.loaded {
		evidence = fmt.Sprintf("launchd reports the job %s. What the agent last said is in %s.", job.state, s.inst.darwinLog(o.Mode))
	}
	return []Finding{s.notRunningFinding(evidence, job.loaded)}
}

func (s *session) darwinPortsFindings(tcp map[int]bool, tcpKnown bool) []Finding {
	o := s.inst.opts
	udp, udpKnown := s.darwinPorts("udp")
	f := portsFindings("TCP", tcp, tcpKnown, o.portList())
	return append(f, portsFindings("UDP", udp, udpKnown, o.portList())...)
}

// darwinPorts lists the ports of proto that something waits on, on a real
// interface and not the loopback one.
func (s *session) darwinPorts(proto string) (map[int]bool, bool) {
	out, err := s.query("netstat", "-an", "-p", proto)
	if err != nil {
		return nil, false
	}
	return parseBSDNetstat(out), true
}

// parseBSDNetstat lists the ports in a BSD `netstat -an` output: TCP sockets
// that listen, and UDP sockets that are not connected. The port is behind
// the address's last dot.
func parseBSDNetstat(out string) map[int]bool {
	ports := map[int]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[4] != "*.*" {
			continue
		}
		switch {
		case strings.HasPrefix(f[0], "tcp") && len(f) > 5 && f[5] == "LISTEN":
		case strings.HasPrefix(f[0], "udp"):
		default:
			continue
		}
		dot := strings.LastIndexByte(f[3], '.')
		if dot < 0 {
			continue
		}
		host := f[3][:dot]
		port, ok := agentPort("x:" + f[3][dot+1:])
		if !ok || isLoopback(host) {
			continue
		}
		ports[port] = true
	}
	return ports
}

// darwinFirewallFinding is about the application firewall.
func (s *session) darwinFirewallFinding() Finding {
	fw := s.darwinFirewall()
	exe := s.inst.opts.Exe
	allow := firewallCommand("--add", exe) + " && " + firewallCommand("--unblockapp", exe)
	switch {
	case !fw.known:
		return warnf("Could not tell whether a firewall is in the way", "The macOS firewall's tool did not answer.",
			"Look in System Settings > Network > Firewall.")
	case !fw.on:
		return okf("The macOS firewall is off", "Firewalls of other makers are not checked.")
	case fw.blockAll:
		return errf("The macOS firewall blocks all incoming connections",
			"It is set to block everything, whatever its list of programs says. Other devices cannot discover or reach this one over the LAN.",
			"Turn that off in System Settings > Network > Firewall > Options.")
	case fw.blocked:
		return errf("The macOS firewall blocks tailpaw", "Its entry for this program refuses incoming connections. That is what answering Deny to macOS' question leaves behind.",
			firewallCommand("--unblockapp", exe))
	case fw.allowed:
		return okf("The macOS firewall lets tailpaw in", "Its entry for this program allows incoming connections.")
	}
	return warnf("The macOS firewall may keep the LAN out",
		"It is on, and has no entry for this program. macOS asks at the desktop when the agent first listens, and until someone answers, nothing gets in.", allow)
}
