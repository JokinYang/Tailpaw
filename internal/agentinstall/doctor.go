package agentinstall

import (
	"fmt"
	"net"
	"strings"

	"tailpaw/internal/agent"
)

// doctor runs this platform's checks.
func (s *session) doctor() ([]Finding, error) {
	switch s.inst.goos {
	case "windows":
		return s.doctorWindows()
	case "darwin":
		return s.doctorDarwin()
	}
	return s.doctorLinux()
}

func okf(title, detail string) Finding {
	return Finding{Severity: SeverityOK, Title: title, Detail: detail}
}

func warnf(title, detail, fix string) Finding {
	return Finding{Severity: SeverityWarn, Title: title, Detail: detail, Fix: fix}
}

func errf(title, detail, fix string) Finding {
	return Finding{Severity: SeverityError, Title: title, Detail: detail, Fix: fix}
}

// describeAgent puts what the running agent said about itself in a
// sentence.
func describeAgent(st agent.ControlStatus) string {
	s := fmt.Sprintf("%s, version %s", st.Name, st.Version)
	if st.SSHAddr != "" {
		s += ", direct SSH on " + st.SSHAddr
	}
	if ips := st.Device.LAN.IPs; len(ips) > 0 {
		s += ", at " + strings.Join(ips, ", ")
	}
	return s + "."
}

// unreachableFinding is for ports that are bound while nobody answers on
// the control channel: the agent may be there, under another account or
// with another data directory, and this process cannot tell.
func unreachableFinding(dataDir string, listening int) Finding {
	return warnf(
		fmt.Sprintf("Something listens on TCP %d, but the agent does not answer", listening),
		fmt.Sprintf("A process has the port of direct SSH, yet nothing answers the control channel in %s. The agent may be running under another account or with another data directory.", dataDir),
		"Ask it directly: tailpaw agent status --data-dir <its data directory>",
	)
}

// notRunningFinding is for when no agent is there. evidence is how that
// was told, in a sentence. startsByItself says whether something is set up
// to start the agent: signing out and in again, or starting its unit, only
// helps when there is, and a unit that was never installed cannot be
// started at all.
func (s *session) notRunningFinding(evidence string, startsByItself bool) Finding {
	o := s.inst.opts
	if s.inst.goos == "windows" {
		if o.Mode == ModeService {
			if !startsByItself {
				return errf("The agent is not running", evidence, s.installCommand()+" as administrator")
			}
			return errf("The agent is not running", evidence, "Start the service from an elevated PowerShell window: Start-Service "+Name)
		}
		now := fmt.Sprintf("\"%s\" %s", o.Exe, strings.Join(quotedArgs(runArgsFor(o, "windows")), " "))
		if startsByItself {
			return errf("The agent is not running", evidence, "Sign out and in again, or start it now: "+now)
		}
		return errf("The agent is not running", evidence, "Start it now: "+now+". To have it start at sign-in: "+s.installCommand()+".")
	}
	if o.Mode == ModeService {
		if !startsByItself {
			return errf("The agent is not running", evidence, s.installCommand()+" with sudo")
		}
		if s.inst.goos == "darwin" {
			return errf("The agent is not running", evidence, "Start it: sudo launchctl kickstart "+s.inst.launchdTarget(ModeService))
		}
		return errf("The agent is not running", evidence, "Start it: sudo systemctl start "+unitName)
	}
	if !startsByItself {
		return errf("The agent is not running", evidence,
			fmt.Sprintf("Start it now: \"%s\" %s. To have it start at login: %s.", o.Exe, strings.Join(quotedArgs(runArgsFor(o, s.inst.goos)), " "), s.installCommand()))
	}
	if s.inst.goos == "darwin" {
		return errf("The agent is not running", evidence, "Start it: launchctl kickstart "+s.inst.launchdTarget(ModeUser))
	}
	return errf("The agent is not running", evidence, "Start it: systemctl --user start "+unitName)
}

// installCommand is `tailpaw agent install` as a finding should tell
// someone to run it on this machine: in the mode that was asked about, with
// every setting it was given that is not the default, and on Windows for
// the networks the machine is on. A finding made for `doctor
// --firewall-profile any`, for other ports or for another data directory,
// that named a plain install would have had something else installed than
// what it judged: rules that leave out the network, rules for other ports,
// or an agent that starts without its identity and its clients.
func (s *session) installCommand() string {
	o, goos := s.inst.opts, s.inst.goos
	cmd := "tailpaw agent install"
	if o.Mode == ModeService {
		cmd += " --mode service"
		if goos != "windows" && o.ServiceUser != "" {
			cmd += " --service-user " + o.ServiceUser
		}
	}
	switch {
	case s.rulesLeaveOutPublic():
		cmd += " --firewall-profile " + FirewallAny
	case o.FirewallProfile != FirewallPrivate:
		cmd += " --firewall-profile " + o.FirewallProfile
	}
	if o.SSHPort != DefaultSSHPort {
		cmd += fmt.Sprintf(" --ssh-port %d", o.SSHPort)
	}
	if o.RelayPort != DefaultRelayPort {
		cmd += fmt.Sprintf(" --relay-port %d", o.RelayPort)
	}
	if dir := o.givenDataDir(goos); dir != "" {
		cmd += " " + strings.Join(quotedArgs([]string{"--data-dir", dir}), " ")
	}
	return cmd
}

// rulesLeaveOutPublic reports whether a plain install would leave Public
// networks out while this machine is on one. Rules for Private and Domain
// networks do nothing on a Public one, and Windows calls a network Public
// until someone says otherwise: a direct Ethernet cable and a phone hotspot
// always are. An install that replaces rules which cover that network with
// ones that do not is what this keeps a finding from recommending.
func (s *session) rulesLeaveOutPublic() bool { return len(s.publicLeftOut()) > 0 }

// publicLeftOut names the Public networks this machine is on that the
// rules this install makes would not apply to.
func (s *session) publicLeftOut() []string {
	o := s.inst.opts
	if s.inst.goos != "windows" || o.coversProfile("public") {
		return nil
	}
	return s.networks().public()
}

// networkFix is what to do when rules leave out a network the machine is on.
const networkFix = "Either change the network's profile in Windows (Settings > Network & Internet > the connection > Private network), " +
	"or let the rules apply to every network, Public ones included: run \"tailpaw agent install --firewall-profile any\" as administrator. " +
	"They still let in the local subnet only."

// portsFindings names the ports nothing is bound to. A port that is not
// bound cannot be reached, whatever the firewall says.
func portsFindings(proto string, bound map[int]bool, known bool, want []int) []Finding {
	if !known {
		return nil
	}
	var missing []string
	for _, n := range want {
		if !bound[n] {
			missing = append(missing, fmt.Sprintf("%s %d", proto, n))
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return []Finding{warnf(
		"Not every port is listening: "+strings.Join(missing, ", "),
		"Nothing is bound to "+strings.Join(missing, ", ")+" on a network interface. Whatever is missing stays unreachable.",
		"Stop any other copy of the agent, then start this one again; tailpaw agent status says what it listens on.",
	)}
}

// agentPort is the port in the address the agent reports for direct SSH.
func agentPort(addr string) (int, bool) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, false
	}
	n := 0
	for _, c := range port {
		if c < '0' || c > '9' || n > 65535 {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, n > 0
}
