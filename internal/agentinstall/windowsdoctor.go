package agentinstall

import (
	"errors"
	"fmt"
	"path"
	"slices"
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
	// networksOnly says that every problem is about the networks the rules
	// apply to, on a machine whose networks are known: the rules are right
	// in every other respect, and the networks they leave out are what
	// keeps the LAN out.
	networksOnly bool
	// letIn and partial are the connections the rules let the LAN in
	// through and those they leave out, when they do both: the machine is
	// on networks of more than one kind, and the rules apply on some.
	letIn, partial []string
	// unreadable is why the rules could not be read, when they could not.
	// No rules at all is not that: it is an empty rules list.
	unreadable string
}

// netInfo is what the machine is connected to, as far as one call could
// tell.
type netInfo struct {
	// active is the connections that carry traffic.
	active []netProfile
	// known is false when PowerShell did not say which networks there are.
	// Nothing is concluded about networks then.
	known bool
}

// networks asks PowerShell, once per call, which networks this machine is
// on.
func (s *session) networks() netInfo {
	if s.nets == nil {
		out, err := s.query(powershell, networkProfileArgs()...)
		active := activeNetProfiles(out)
		s.nets = &netInfo{active: active, known: err == nil && len(active) > 0}
	}
	return *s.nets
}

// public names the connections Windows applies its Public profile to.
func (n netInfo) public() []string {
	var out []string
	for _, p := range n.active {
		if firewallCategory(p.category) == "public" {
			out = append(out, p.alias)
		}
	}
	return out
}

// firewallCategory puts a network's category as PowerShell spells it in the
// firewall's own terms: domain, private or public.
func firewallCategory(category string) string {
	switch strings.ToLower(category) {
	case "public":
		return "public"
	case "domainauthenticated", "domain":
		return "domain"
	}
	return "private"
}

// netKind is one kind of network the machine is on.
type netKind struct {
	category    string // domain, private or public
	connections []string
}

// firewallNeed is what the firewall rules have to let the LAN in on: the
// networks this machine is on, when they could be read, and otherwise the
// networks this install is set to. Rules for Private and Domain networks do
// nothing on a Public one, so what a machine is on is what its rules are
// held to; an install's setting only stands in for it.
type firewallNeed struct {
	kinds []netKind
	// profile is what the rules are held to when kinds is empty.
	profile string
}

// firewallNeed is what the rules named Tailpaw have to let in on this
// machine.
func (s *session) firewallNeed() firewallNeed {
	need := firewallNeed{profile: s.inst.opts.FirewallProfile}
	n := s.networks()
	if !n.known {
		return need
	}
	for _, p := range n.active {
		category := firewallCategory(p.category)
		i := 0
		for i < len(need.kinds) && need.kinds[i].category != category {
			i++
		}
		if i == len(need.kinds) {
			need.kinds = append(need.kinds, netKind{category: category})
		}
		if p.alias != "" && !contains(need.kinds[i].connections, p.alias) {
			need.kinds[i].connections = append(need.kinds[i].connections, p.alias)
		}
	}
	return need
}

// categories lists the networks the rules have to apply on, as one list for
// profilesCover.
func (n firewallNeed) categories() string {
	if len(n.kinds) == 0 {
		return n.profile
	}
	var out []string
	for _, k := range n.kinds {
		out = append(out, k.category)
	}
	return strings.Join(out, ",")
}

// names the connections of the given categories.
func (n firewallNeed) names(categories ...string) []string {
	var out []string
	for _, k := range n.kinds {
		if contains(categories, k.category) {
			out = append(out, k.connections...)
		}
	}
	return out
}

// networkFault says why a rule's networks keep the agent's traffic out.
func (n firewallNeed) networkFault(label string, profiles []string) string {
	applies := strings.Join(profiles, ",")
	if len(n.kinds) == 0 {
		return fmt.Sprintf("%s applies to %s networks, this install is set to %s", label, applies, n.profile)
	}
	var missing []string
	for _, k := range n.kinds {
		if !contains(profiles, k.category) {
			missing = append(missing, k.category)
		}
	}
	fault := fmt.Sprintf("%s applies to %s networks, but this machine is on %s ones", label, applies, strings.Join(missing, ","))
	if where := n.names(missing...); len(where) > 0 {
		fault += " (" + strings.Join(where, ", ") + ")"
	}
	return fault
}

// profileWords names a firewall profile's networks for a person: "Private
// and Domain".
func profileWords(profile string) string {
	parts := strings.Split(profile, ",")
	for i, p := range parts {
		parts[i] = strings.ToUpper(p[:1]) + p[1:]
	}
	return strings.Join(parts, " and ")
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
	return f, nil
}

// startsByItself reports whether something is set up to start the agent,
// and whether it starts this very tailpaw: the service in service mode, the
// Run entry otherwise. Nothing is concluded from what could not be read.
func (s *session) startsByItself() bool {
	o := s.inst.opts
	if o.Mode == ModeService {
		svc, err := s.inst.serviceStatus(s.ctx)
		return err == nil && svc.Exists
	}
	value, exists, err := s.autostartValue()
	if err != nil || !exists {
		return false
	}
	started := exeOfCommandLine(value)
	return started == "" || samePath("windows", started, o.Exe)
}

// windowsStartFindings is about what starts the agent: the Run value or
// the service, whichever mode was asked about, and having both.
func (s *session) windowsStartFindings() []Finding {
	o := s.inst.opts
	fix := s.installCommand()
	if o.Mode == ModeService {
		fix += " as administrator"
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
	st, reachable := s.agentStatus()
	// The ports findings are for an agent that is there: with none running,
	// that nothing is bound is the same fact as that it is not running, not
	// another finding.
	ports := func(want []int) []Finding {
		udp, udpKnown := s.listeningPorts("udp")
		return append(portsFindings("TCP", tcp, tcpKnown, want), portsFindings("UDP", udp, udpKnown, o.portList())...)
	}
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
		f = append(f, ports(tcpWant)...)
	case tcpKnown && tcp[o.SSHPort] && s.controlDenied():
		// The agent is there and keeps to its account, as a service's
		// does: nothing is wrong with it, only with who is asking.
		detail := fmt.Sprintf("The agent's endpoint is in %s, and this process may not read it: it belongs to the account the agent runs as and to the administrators. An agent installed as a service runs as SYSTEM.", s.dataDir())
		if o.Mode == ModeService {
			// A service reports to a file, since it has no terminal to
			// print to; this account can read that much of its directory.
			detail += fmt.Sprintf(" What it reports is in %s.", pathFor("windows", s.dataDir(), agentLogFile))
		}
		f = append(f, warnf(fmt.Sprintf("Something listens on TCP %d, but the agent is not this account's to ask", o.SSHPort), detail, s.deniedFix()))
		f = append(f, ports(tcpWant)...)
	case tcpKnown && tcp[o.SSHPort]:
		f = append(f, unreachableFinding(s.dataDir(), o.SSHPort))
		f = append(f, ports(tcpWant)...)
	case tcpKnown:
		f = append(f, s.notRunningFinding(fmt.Sprintf("Nothing listens on TCP %d, the port of direct SSH.", o.SSHPort), s.startsByItself()))
	default:
		f = append(f, warnf("Could not list the listening ports", "netstat did not answer, so nothing here says whether the agent is running.", "Run \"netstat -ano -p tcp\" by hand."))
		f = append(f, ports(tcpWant)...)
	}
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
// ones Windows created behind the user's back. The rules are judged by the
// networks this machine is on, not by this install's settings: a rule that
// covers every network the device is on lets the LAN in, whatever an
// install would have made instead.
func (s *session) windowsFirewallFindings() []Finding {
	o := s.inst.opts
	st := s.readFirewallHeldTo(s.firewallNeed())
	install := "Run \"" + s.installCommand() + "\" as administrator"
	var f []Finding
	switch {
	case st.unreadable != "":
		f = append(f, warnf("Could not read the firewall rules", "netsh said: "+st.unreadable,
			"Run \"netsh advfirewall firewall show rule name="+Name+"\" by hand."))
	case len(st.rules) == 0:
		f = append(f, errf("No firewall rules for "+Name,
			"Without rules, Windows asks the first time the agent listens on a network whether tailpaw.exe may be reached. Choosing Cancel makes Windows create rules that block the program, and nothing on the LAN can reach this device afterwards.",
			install+" once. If Windows asks before that, choose Allow access."))
	case len(st.problems) == 0 && len(st.partial) == 0:
		f = append(f, okf("Windows Firewall lets the LAN reach "+Name,
			fmt.Sprintf("Rules named %s let TCP and UDP %s in, from the local subnet, on %s networks.", Name, o.ports(), ruleProfiles(st.rules))))
	case st.blocked && st.networksOnly:
		f = append(f, errf("Windows Firewall keeps the LAN out",
			"On the networks this machine is on right now, the rules do not apply: "+strings.Join(st.problems, "; ")+".", networkFix))
	case st.blocked:
		f = append(f, errf("Windows Firewall keeps the LAN out", strings.Join(st.problems, "; ")+".",
			install+": it replaces the rules named "+Name+"."))
	case len(st.problems) == 0:
		// In through the ones the rules apply on, and kept out through the
		// others: that is how it is on a private LAN with a public
		// virtual adapter as well.
		f = append(f, warnf("Windows Firewall lets the LAN in through some of this machine's networks only",
			fmt.Sprintf("Rules named %s apply to %s networks: devices reaching this computer through %s get in, and devices coming through %s are kept out.",
				Name, ruleProfiles(st.rules), strings.Join(st.letIn, ", "), strings.Join(st.partial, ", ")),
			networkFix))
	default:
		f = append(f, warnf("The firewall rules differ from this install's settings", strings.Join(st.problems, "; ")+".",
			install+" to replace them."))
	}
	if blocking := s.windowsBlockingFinding(); blocking != nil {
		f = append(f, *blocking)
	}
	return f
}

// readFirewall asks netsh about the rules named Tailpaw and says what is
// wrong with them. It asks nothing else: the rules are held to the networks
// this install is set to, which is all that can be told without asking what
// the machine is connected to.
func (s *session) readFirewall() firewallState {
	return s.readFirewallHeldTo(firewallNeed{profile: s.inst.opts.FirewallProfile})
}

// readFirewallHeldTo is readFirewall with the rules held to need.
func (s *session) readFirewallHeldTo(need firewallNeed) firewallState {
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
	return ruleProblems(rules, s.inst.opts, need)
}

// isNoRulesMatch is netsh saying that nothing matched, in either language.
func isNoRulesMatch(out string) bool {
	out = strings.ToLower(out)
	return strings.Contains(out, "no rules match") || strings.Contains(out, "没有与指定标准相匹配的规则")
}

// ruleProblems says whether the rules let the agent's traffic in on the
// networks the machine is on, and lists what keeps it out, one item per
// rule at fault.
//
// Windows holds a rule to the network the traffic came in on, one at a
// time. So a rule that applies on some of this machine's networks does
// its part: devices reaching the machine through the others are kept out,
// which is said as networks left out, not as the whole LAN kept out. That
// is how it is on a machine on a private LAN with a public virtual
// adapter as well, a proxy's or a VPN's: the LAN gets in all the same.
// Only when no network the machine is on is let in is the LAN out.
func ruleProblems(rules []fwRule, o Options, need firewallNeed) firewallState {
	st := firewallState{rules: rules}
	want := strings.Split(need.categories(), ",") // the networks the machine is on, one at a time
	if len(need.kinds) == 0 {
		want = nil // not known: the rules are held to the install's setting as a whole
	}
	covered := make([]bool, len(want)) // whether both protocols have a rule that applies on the network
	// lacking says, per network, the protocols no rule of which applies
	// there and that did not say so itself.
	lacking := make([][]string, len(want))
	first, allAboutNetworks := true, true
	for _, protocol := range []string{"TCP", "UDP"} {
		allows := make([]bool, len(want)) // whether a rule of this protocol applies on the network
		seen, said, aboutNetworks := false, false, true
		for _, r := range rules {
			if !strings.EqualFold(r.Protocol, protocol) || r.Direction != "in" {
				continue
			}
			seen = true
			fault, networks := ruleFault(r, protocol, o, need.categories(), need)
			if fault == "" {
				for i := range allows {
					allows[i] = true
				}
				continue
			}
			aboutNetworks = aboutNetworks && networks
			allAboutNetworks = allAboutNetworks && networks
			if networks && len(want) > 0 {
				// Where it applies, it lets the traffic in.
				some := false
				for i, category := range want {
					if profilesCover(r.Profiles, category) {
						allows[i], some = true, true
					}
				}
				if some {
					continue
				}
			}
			said = true
			st.problems = append(st.problems, fault)
		}
		switch {
		case !seen:
			st.problems = append(st.problems, "there is no "+protocol+" rule")
			st.blocked, allAboutNetworks = true, false
		case !slices.Contains(allows, true) && !(aboutNetworks && len(want) == 0):
			// Nothing is let in on any network the machine is on. Rules
			// that only differ from this install's setting cannot be
			// judged without the networks, and are not called blocked.
			st.blocked = true
		}
		for i := range covered {
			covered[i] = allows[i] && (first || covered[i])
			if !allows[i] && !said {
				lacking[i] = append(lacking[i], protocol)
			}
		}
		first = false
	}
	if len(want) == 0 {
		st.networksOnly = len(st.problems) > 0 && allAboutNetworks
		return st
	}
	var letIn, leftOut []int
	for i, ok := range covered {
		if ok {
			letIn = append(letIn, i)
		} else {
			leftOut = append(leftOut, i)
		}
	}
	switch {
	case len(letIn) == 0:
		// No network has both protocols letting traffic in on it.
		st.blocked = true
		for i, protocols := range lacking {
			if len(protocols) > 0 {
				st.problems = append(st.problems, fmt.Sprintf("%s rule does not apply on %s networks (%s)",
					strings.Join(protocols, " and "), want[i], strings.Join(need.kinds[i].connections, ", ")))
			}
		}
	case len(leftOut) > 0 && !st.blocked:
		for _, i := range letIn {
			st.letIn = append(st.letIn, need.namesOf(i)...)
		}
		for _, i := range leftOut {
			st.partial = append(st.partial, need.namesOf(i)...)
		}
	}
	st.networksOnly = len(st.problems) > 0 && allAboutNetworks
	return st
}

// namesOf names the i-th network: by its connections, or, where none
// was read, by its kind.
func (n firewallNeed) namesOf(i int) []string {
	if len(n.kinds[i].connections) > 0 {
		return n.kinds[i].connections
	}
	return []string{n.kinds[i].category + " networks"}
}

// ruleFault says what keeps one inbound rule from letting the agent's
// traffic in, and whether that is only a matter of the networks it applies
// to.
func ruleFault(r fwRule, protocol string, o Options, want string, need firewallNeed) (fault string, aboutNetworks bool) {
	label := protocol + " rule"
	switch {
	case !r.Enabled:
		return label + " is disabled", false
	case r.Action == "block":
		return label + " blocks the program", false
	case r.Program != "" && r.Program != "any" && !samePath("windows", r.Program, o.Exe):
		return fmt.Sprintf("%s is for another copy, %s", label, r.Program), false
	case !portCovers(r.LocalPort, o.portList()...):
		return fmt.Sprintf("%s covers ports %s, the agent uses %s", label, r.LocalPort, o.ports()), false
	case !profilesCover(r.Profiles, want):
		return need.networkFault(label, r.Profiles), true
	}
	return "", false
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
