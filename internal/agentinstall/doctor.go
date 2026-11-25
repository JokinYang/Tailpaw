package agentinstall

import (
	"fmt"
	"net"
	"strings"

	"tailpaw/internal/agent"
)

// doctor runs this platform's checks.
func (s *session) doctor() ([]Finding, error) {
	if s.inst.goos == "windows" {
		return s.doctorWindows()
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
// was told, in a sentence.
func (s *session) notRunningFinding(evidence string) Finding {
	o := s.inst.opts
	if s.inst.goos == "windows" {
		if o.Mode == ModeService {
			return errf("The agent is not running", evidence, "Start the service from an elevated PowerShell window: Start-Service "+Name)
		}
		return errf("The agent is not running", evidence,
			fmt.Sprintf("Sign out and in again, or start it now: \"%s\" %s", o.Exe, strings.Join(quotedArgs(runArgsFor(o, "windows")), " ")))
	}
	if o.Mode == ModeService {
		return errf("The agent is not running", evidence, "Start it: sudo systemctl start "+unitName)
	}
	return errf("The agent is not running", evidence, "Start it: systemctl --user start "+unitName)
}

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
