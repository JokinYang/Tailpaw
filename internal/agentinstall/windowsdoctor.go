package agentinstall

import (
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"unicode"
)

// powershell is how Doctor reads what only PowerShell can tell it.
const powershell = "powershell"

// fwRule is one firewall rule as netsh shows it.
type fwRule struct {
	Name      string
	Enabled   bool
	Direction string   // "in" or "out"
	Profiles  []string // domain, private, public, any
	Protocol  string   // TCP, UDP, any, or a number
	LocalPort string   // "47474-47475", "80,443", "any"
	Action    string   // allow, block, bypass
	Program   string   // a path, or "any"; empty when netsh did not say
}

// firewallState is what the rules named Tailpaw amount to.
type firewallState struct {
	rules []fwRule
	// problems say what is wrong with the rules, in words.
	problems []string
	// blocked says the rules, as they are, keep the agent's traffic out.
	blocked bool
	// unreadable is why the rules could not be read, when they could not.
	// No rules at all is not that: it is an empty rules list.
	unreadable string
}

var errNetshUnreadable = errors.New("netsh output in a language this program does not read")

// netshLabels names the fields of `netsh … show rule` in the languages
// Tailpaw has met, English and Simplified Chinese: netsh localizes its
// output and says 规则名称 where English says Rule Name. The keys are in
// lookup form, see netshField. Output in another language is reported as
// unreadable rather than guessed at.
var netshLabels = map[string]string{
	"rulename": "name", "规则名称": "name",
	"enabled": "enabled", "已启用": "enabled",
	"direction": "direction", "方向": "direction",
	"profiles": "profiles", "配置文件": "profiles",
	"protocol": "protocol", "协议": "protocol",
	"localport": "localport", "本地端口": "localport",
	"action": "action", "操作": "action",
	"program": "program", "程序": "program",
	"applicationname": "program",
}

// netshValues puts netsh's localized values in one spelling.
var netshValues = map[string]string{
	"yes": "true", "是": "true",
	"no": "false", "否": "false",
	"in": "in", "入": "in",
	"out": "out", "出": "out",
	"allow": "allow", "允许": "allow",
	"block": "block", "阻止": "block",
	"bypass": "bypass",
	"any":    "any", "任何": "any",
	"domain": "domain", "域": "domain",
	"private": "private", "专用": "private",
	"public": "public", "公用": "public",
}

// doctorWindows goes through what keeps an agent from starting by itself
// or from being reached, in the order a person would fix them.
func (s *session) doctorWindows() ([]Finding, error) {
	var f []Finding
	f = append(f, s.windowsStartFindings()...)
	f = append(f, s.windowsRunningFindings()...)
	f = append(f, s.windowsFirewallFindings()...)
	if n := s.windowsNetworkFinding(); n != nil {
		f = append(f, *n)
	}
	return f, nil
}

// windowsStartFindings is about what starts the agent: the Run value or
// the service, whichever mode was asked about, and having both.
func (s *session) windowsStartFindings() []Finding {
	o := s.inst.opts
	fix := "tailpaw agent install"
	if o.Mode == ModeService {
		fix = "tailpaw agent install as administrator (service mode)"
	}
	value, exists, valueErr := s.autostartValue()
	svc, svcErr := s.inst.serviceStatus(s.ctx)
	var f []Finding
	if o.Mode == ModeService {
		svcExe := exeOfCommandLine(svc.Command)
		switch {
		case svcErr != nil:
			f = append(f, errf("Could not ask about the "+Name+" service", firstLine(svcErr.Error()), fix))
		case !svc.Exists:
			f = append(f, errf("The "+Name+" service is not registered", "Nothing starts the agent when the machine boots.", fix))
		case svcExe != "" && !samePath("windows", svcExe, o.Exe):
			f = append(f, warnf("The "+Name+" service starts another tailpaw",
				fmt.Sprintf("The service runs `%s`, but this tailpaw is `%s`. Installing again points the service at this one.", svc.Command, o.Exe), fix))
		case !svc.Running:
			f = append(f, errf("The "+Name+" service is not running",
				fmt.Sprintf("Its state is %s. If it stops again right after being started, the Windows event log (System) says why.", stateWord(svc)),
				"Start it from an elevated PowerShell window: Start-Service "+Name))
		default:
			f = append(f, okf("The "+Name+" service is running",
				"It runs in session 0 as the SYSTEM account: there is no desktop there, and its environment and data directory are not yours. Debugging software with a user interface needs user mode."))
		}
	} else {
		started := exeOfCommandLine(value)
		switch {
		case valueErr != nil:
			f = append(f, errf("Could not read the autostart entry", firstLine(valueErr.Error()), fix))
		case !exists:
			f = append(f, errf("Tailpaw does not start at login",
				"Nothing starts the agent when this account signs in, so after a restart it is gone until someone starts it by hand.", fix))
		case started != "" && !samePath("windows", started, o.Exe):
			f = append(f, warnf("The autostart entry starts another tailpaw",
				fmt.Sprintf("The entry runs `%s`, but this tailpaw is `%s`. That copy may be an old one. Installing again points the entry at this one.", value, o.Exe), fix))
		default:
			f = append(f, okf("Tailpaw starts at login",
				fmt.Sprintf("When this account signs in, Windows runs `%s`, with no window on the desktop.", value)))
		}
	}
	if svcErr == nil && svc.Exists && valueErr == nil && exists {
		f = append(f, warnf("Both the autostart entry and the service are installed",
			"Both would start an agent, and the two compete for the same ports: only one wins.",
			"tailpaw agent uninstall removes both; install again in the mode you want."))
	}
	return f
}

// windowsRunningFindings is about whether there is an agent to reach, and
// on which ports.
func (s *session) windowsRunningFindings() []Finding {
	o := s.inst.opts
	tcp, tcpKnown := s.listeningPorts("tcp")
	udp, udpKnown := s.listeningPorts("udp")
	st, reachable := s.agentStatus()
	var f []Finding
	tcpWant := o.portList()
	switch {
	case reachable:
		f = append(f, okf("The agent is running", describeAgent(st)))
		if port, ok := agentPort(st.SSHAddr); ok && port != o.SSHPort {
			f = append(f, warnf("The agent listens on another port than its firewall rules cover",
				fmt.Sprintf("Direct SSH answers on TCP %d, while the rules let in %s.", port, o.ports()),
				"Start the agent on port "+strconv.Itoa(o.SSHPort)+", or install again with the port it uses."))
			tcpWant = replacePort(tcpWant, o.SSHPort, port)
		}
	case tcpKnown && tcp[o.SSHPort]:
		f = append(f, unreachableFinding(s.dataDir(), o.SSHPort))
	case tcpKnown:
		f = append(f, s.notRunningFinding(fmt.Sprintf("Nothing listens on TCP %d, the port of direct SSH.", o.SSHPort)))
	default:
		f = append(f, warnf("Could not list the listening ports", "netstat did not answer, so nothing here says whether the agent is running.", "Run \"netstat -ano -p tcp\" by hand."))
	}
	f = append(f, portsFindings("TCP", tcp, tcpKnown, tcpWant)...)
	f = append(f, portsFindings("UDP", udp, udpKnown, o.portList())...)
	return f
}

// replacePort swaps one expected port for the one the agent reports, keeping
// the list a range only when it still is one.
func replacePort(want []int, old, n int) []int {
	out := make([]int, 0, len(want))
	for _, p := range want {
		if p == old {
			p = n
		}
		out = append(out, p)
	}
	return out
}

// listeningPorts lists the ports bound on a real interface, not the
// loopback one: a port bound there is unreachable from the LAN whatever
// else is true.
func (s *session) listeningPorts(proto string) (map[int]bool, bool) {
	out, err := s.query("netstat", "-ano", "-p", proto)
	if err != nil {
		return nil, false
	}
	return parseNetstat(out), true
}

// windowsFirewallFindings is about the rules named Tailpaw, and about the
// ones Windows created behind the user's back.
func (s *session) windowsFirewallFindings() []Finding {
	o := s.inst.opts
	st := s.readFirewall()
	var f []Finding
	switch {
	case st.unreadable != "":
		f = append(f, warnf("Could not read the firewall rules", "netsh said: "+st.unreadable,
			"Run \"netsh advfirewall firewall show rule name="+Name+"\" by hand."))
	case len(st.rules) == 0:
		f = append(f, errf("No firewall rules for "+Name,
			"Without rules, Windows asks the first time the agent listens on a network whether tailpaw.exe may be reached. Choosing Cancel makes Windows create rules that block the program, and nothing on the LAN can reach this device afterwards.",
			"Run \"tailpaw agent install\" as administrator once. If Windows asks before that, choose Allow access."))
	case len(st.problems) == 0:
		f = append(f, okf("Windows Firewall lets the LAN reach "+Name,
			fmt.Sprintf("Rules named %s let TCP and UDP %s in, from the local subnet, on %s networks.", Name, o.ports(), ruleProfiles(st.rules))))
	case st.blocked:
		f = append(f, errf("Windows Firewall keeps the LAN out", strings.Join(st.problems, "; ")+".",
			"Run \"tailpaw agent install\" as administrator: it replaces the rules named "+Name+"."))
	default:
		f = append(f, warnf("The firewall rules differ from this install's settings", strings.Join(st.problems, "; ")+".",
			"Run \"tailpaw agent install\" as administrator to replace them."))
	}
	if blocking := s.windowsBlockingFinding(); blocking != nil {
		f = append(f, *blocking)
	}
	return f
}

// readFirewall asks netsh about the rules named Tailpaw and says what is
// wrong with them.
func (s *session) readFirewall() firewallState {
	out, err := s.query(netsh, firewallShowArgs...)
	rules, perr := parseNetshRules(out)
	if perr != nil {
		if err != nil && isNoRulesMatch(out) {
			return firewallState{problems: []string{"there are none"}}
		}
		why := firstLine(out)
		if why == "" && err != nil {
			why = err.Error()
		}
		if perr == errNetshUnreadable && why == "" {
			why = perr.Error()
		}
		return firewallState{unreadable: why}
	}
	problems, blocked := ruleProblems(rules, s.inst.opts)
	return firewallState{rules: rules, problems: problems, blocked: blocked}
}

// isNoRulesMatch is netsh saying that nothing matched, in either language.
func isNoRulesMatch(out string) bool {
	out = strings.ToLower(out)
	return strings.Contains(out, "no rules match") || strings.Contains(out, "没有与指定标准相匹配的规则")
}

// ruleProblems says whether the rules let the agent's traffic in from the
// local subnet, and lists what keeps it out, one item per rule at fault.
func ruleProblems(rules []fwRule, o Options) (problems []string, blocked bool) {
	for _, protocol := range []string{"TCP", "UDP"} {
		allowed, seen, onlyProfile := false, false, true
		for _, r := range rules {
			if !strings.EqualFold(r.Protocol, protocol) || r.Direction != "in" {
				continue
			}
			seen = true
			label := protocol + " rule"
			var fault string
			switch {
			case !r.Enabled:
				fault = label + " is disabled"
			case r.Action == "block":
				fault = label + " blocks the program"
			case r.Program != "" && r.Program != "any" && !samePath("windows", r.Program, o.Exe):
				fault = fmt.Sprintf("%s is for another copy, %s", label, r.Program)
			case !portCovers(r.LocalPort, o.portList()...):
				fault = fmt.Sprintf("%s covers ports %s, the agent uses %s", label, r.LocalPort, o.ports())
			case !profilesCover(r.Profiles, o.FirewallProfile):
				fault = fmt.Sprintf("%s applies to %s networks, this install is set to %s", label, strings.Join(r.Profiles, ","), o.FirewallProfile)
			default:
				allowed = true
				continue
			}
			onlyProfile = onlyProfile && strings.Contains(fault, "applies to")
			problems = append(problems, fault)
		}
		if !seen {
			problems = append(problems, "there is no "+protocol+" rule")
			blocked = true
			continue
		}
		if !allowed && !onlyProfile {
			blocked = true
		}
	}
	return problems, blocked
}

// ruleProfiles is the networks the rules apply to, as one list.
func ruleProfiles(rules []fwRule) string {
	var out []string
	for _, r := range rules {
		for _, p := range r.Profiles {
			if !contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return strings.Join(out, ",")
}

// portCovers says whether a rule's local ports, as netsh spells them,
// include every one of ports.
func portCovers(spec string, ports ...int) bool {
	spec = strings.ToLower(strings.TrimSpace(spec))
	if spec == "" || spec == "any" {
		return true
	}
	covered := map[int]bool{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			a, errA := strconv.Atoi(strings.TrimSpace(lo))
			b, errB := strconv.Atoi(strings.TrimSpace(hi))
			for p := a; errA == nil && errB == nil && p <= b; p++ {
				covered[p] = true
			}
			continue
		}
		if n, err := strconv.Atoi(part); err == nil {
			covered[n] = true
		}
	}
	for _, p := range ports {
		if !covered[p] {
			return false
		}
	}
	return true
}

// profilesCover says whether a rule's networks include every one of want.
func profilesCover(have []string, want string) bool {
	for _, h := range have {
		if h == "any" {
			return true
		}
	}
	for _, w := range strings.Split(want, ",") {
		if !contains(have, w) {
			return false
		}
	}
	return true
}

// parseNetshRules reads what `netsh advfirewall firewall show rule`
// printed. A block starts at each rule name; its fields follow as
// "label: value" lines, in any order.
func parseNetshRules(out string) ([]fwRule, error) {
	var rules []fwRule
	known := 0
	for _, line := range strings.Split(out, "\n") {
		label, value, ok := netshField(line)
		if !ok || netshLabels[label] == "" {
			continue
		}
		known++
		if netshLabels[label] == "name" {
			rules = append(rules, fwRule{Name: value})
			continue
		}
		if len(rules) == 0 {
			continue
		}
		r := &rules[len(rules)-1]
		switch netshLabels[label] {
		case "enabled":
			r.Enabled = value == "true"
		case "direction":
			r.Direction = value
		case "profiles":
			// A list, each network named in the output's language.
			for _, p := range strings.Split(value, ",") {
				if mapped := netshValues[strings.ToLower(strings.TrimSpace(p))]; mapped != "" {
					p = mapped
				}
				r.Profiles = append(r.Profiles, strings.TrimSpace(p))
			}
		case "protocol":
			r.Protocol = value
		case "localport":
			r.LocalPort = value
		case "action":
			r.Action = value
		case "program":
			r.Program = value
		}
	}
	if known == 0 {
		return nil, errNetshUnreadable
	}
	return rules, nil
}

// netshField splits a "label: value" line into its two halves, the label
// in lookup form and the value in one spelling. Either colon will do.
func netshField(line string) (label, value string, ok bool) {
	line = strings.TrimFunc(line, unicode.IsSpace)
	i := strings.IndexAny(line, ":：")
	if i < 0 {
		return "", "", false
	}
	label = strings.ToLower(strings.Join(strings.FieldsFunc(line[:i], unicode.IsSpace), ""))
	value = strings.TrimFunc(line[i+1:], unicode.IsSpace)
	if mapped := netshValues[strings.ToLower(value)]; mapped != "" {
		value = mapped
	}
	return label, value, true
}

// parseNetstat lists the ports a `netstat -ano` output shows as bound on
// a real interface. Only the shape of the data lines is relied on: the
// headings are localized, the data is not.
func parseNetstat(out string) map[int]bool {
	ports := map[int]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || (f[0] != "TCP" && f[0] != "UDP") {
			continue
		}
		if f[0] == "TCP" && !strings.EqualFold(f[len(f)-2], "LISTENING") {
			continue
		}
		host, port, ok := hostPort(f[1])
		if !ok || isLoopback(host) {
			continue
		}
		ports[port] = true
	}
	return ports
}

// hostPort splits netstat's local address, IPv4 or bracketed IPv6.
func hostPort(addr string) (host string, port int, ok bool) {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return "", 0, false
	}
	n, err := strconv.Atoi(addr[i+1:])
	if err != nil || n < 1 || n > 65535 {
		return "", 0, false
	}
	return addr[:i], n, true
}

func isLoopback(host string) bool {
	return strings.HasPrefix(host, "127.") || host == "[::1]" || host == "::1"
}

// windowsBlockingFinding looks for rules that block this very program,
// whatever they are called. Windows creates a pair when Cancel is chosen
// on its "Allow access" prompt, and calls them "TCP Query User {…}" and
// "UDP Query User {…}": looking for Tailpaw alone never finds them, which
// is why a device that said No once stays unreachable for good.
func (s *session) windowsBlockingFinding() *Finding {
	exe := s.inst.opts.Exe
	base := path.Base(strings.ReplaceAll(exe, `\`, "/"))
	out, err := s.query(powershell, programRulesArgs(exe)...)
	if err != nil {
		return nil
	}
	var blocking []string
	for _, r := range parseProgramRules(out) {
		if r.enabled && strings.EqualFold(r.direction, "Inbound") && strings.EqualFold(r.action, "Block") {
			blocking = append(blocking, r.name)
		}
	}
	if len(blocking) == 0 {
		return nil
	}
	return &Finding{
		Severity: SeverityError,
		Title:    "Windows is blocking " + base,
		Detail: fmt.Sprintf("%d inbound rule(s) block this program on every port: %s. Windows creates such rules when Cancel is chosen on its \"Allow access\" prompt. Until they are gone, no device on the LAN can discover or reach this one.",
			len(blocking), strings.Join(blocking, ", ")),
		Fix: fmt.Sprintf("In an elevated PowerShell window, remove every rule for the program, then create the right ones again:\n  Get-NetFirewallApplicationFilter -Program '*%s' | Get-NetFirewallRule | Remove-NetFirewallRule\n  tailpaw agent install\nWhen Windows asks whether tailpaw may access the network, choose Allow access.", base),
	}
}

// programRulesArgs is the PowerShell that lists every firewall rule naming
// the executable, one "name|enabled|direction|action" line per rule.
func programRulesArgs(exe string) []string {
	base := strings.ReplaceAll(path.Base(strings.ReplaceAll(exe, `\`, "/")), "'", "''")
	script := fmt.Sprintf(
		`Get-NetFirewallApplicationFilter -Program '*%s' -ErrorAction SilentlyContinue | Get-NetFirewallRule | ForEach-Object { '{0}|{1}|{2}|{3}' -f $_.Name, $_.Enabled, $_.Direction, $_.Action }; exit 0`, base)
	return []string{"-NoProfile", "-Command", script}
}

type programRule struct {
	name, direction, action string
	enabled                 bool
}

// parseProgramRules reads what programRulesArgs prints.
func parseProgramRules(out string) []programRule {
	var rules []programRule
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimSpace(line), "|")
		if len(f) != 4 {
			continue
		}
		rules = append(rules, programRule{
			name: strings.TrimSpace(f[0]), enabled: strings.EqualFold(strings.TrimSpace(f[1]), "True"),
			direction: strings.TrimSpace(f[2]), action: strings.TrimSpace(f[3]),
		})
	}
	return rules
}

// netProfile is one network connection as PowerShell reports it.
type netProfile struct {
	alias, category, ipv4 string
}

// networkProfileArgs is the PowerShell that lists the networks this
// machine is on: one "interface|category|IPv4 connectivity" line each.
func networkProfileArgs() []string {
	return []string{"-NoProfile", "-Command",
		`Get-NetConnectionProfile | ForEach-Object { '{0}|{1}|{2}' -f $_.InterfaceAlias, $_.NetworkCategory, $_.IPv4Connectivity }`}
}

// windowsNetworkFinding is about the profile of the networks the machine
// is on. Rules for Private and Domain networks do nothing on a Public one,
// and Windows calls a network Public until someone says otherwise: a
// direct Ethernet cable and a phone hotspot always are.
func (s *session) windowsNetworkFinding() *Finding {
	out, err := s.query(powershell, networkProfileArgs()...)
	if err != nil {
		return nil
	}
	var public []string
	for _, p := range activeNetProfiles(out) {
		if strings.EqualFold(p.category, "Public") {
			public = append(public, p.alias)
		}
	}
	if len(public) == 0 {
		return nil
	}
	if networksCoverPublic(s.readFirewall(), s.inst.opts) {
		return nil
	}
	return &Finding{
		Severity: SeverityWarn,
		Title:    "The current network is set to Public",
		Detail: fmt.Sprintf("Windows applies its Public profile to %s. Tailpaw's firewall rules only apply to Private and Domain networks, so on that network other devices cannot discover or reach this one.",
			strings.Join(public, ", ")),
		Fix: "Set the network to Private (Settings > Network & Internet > the connection > Private network), or let the rules apply to every network: run \"tailpaw agent install --firewall-profile any\" as administrator.",
	}
}

// networksCoverPublic says whether the rules as they are let Public
// networks in. What could not be read is trusted to be what was asked
// for.
func networksCoverPublic(st firewallState, o Options) bool {
	if st.unreadable != "" || len(st.rules) == 0 {
		return o.FirewallProfile == FirewallAny
	}
	for _, r := range st.rules {
		if r.Direction == "in" && r.Enabled && r.Action == "allow" && profilesCover(r.Profiles, "public") {
			return true
		}
	}
	return false
}

// activeNetProfiles lists the connections that carry traffic. An adapter
// with nothing on it still has a category, and a virtual one is usually
// Public; neither says anything about the network the device is on.
func activeNetProfiles(out string) []netProfile {
	var active []netProfile
	for _, p := range parseNetProfiles(out) {
		if p.ipv4 == "" || p.ipv4 == "Internet" || p.ipv4 == "LocalNetwork" {
			active = append(active, p)
		}
	}
	return active
}

// parseNetProfiles reads either "interface|category|IPv4 connectivity"
// lines or bare categories.
func parseNetProfiles(out string) []netProfile {
	var ps []netProfile
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimSpace(line), "|")
		for i := range f {
			f[i] = strings.TrimSpace(f[i])
		}
		switch len(f) {
		case 1:
			if isNetCategory(f[0]) {
				ps = append(ps, netProfile{category: f[0]})
			}
		case 3:
			if isNetCategory(f[1]) {
				ps = append(ps, netProfile{alias: f[0], category: f[1], ipv4: f[2]})
			}
		}
	}
	return ps
}

func isNetCategory(s string) bool {
	switch strings.ToLower(s) {
	case "public", "private", "domainauthenticated":
		return true
	}
	return false
}
