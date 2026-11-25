package agentinstall

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"tailpaw/internal/agent"
	"tailpaw/internal/protocol"
)

// The canned outputs come from real machines: an English Windows, and the
// Simplified Chinese one of M0, where netsh prints 规则名称 for Rule Name
// and an ideographic space after the port labels' colon.

func zhRule(name, enabled, direction, profiles, proto, ports, program, action string) string {
	return "\n规则名称:                             " + name + "\n" +
		"----------------------------------------------------------------------\n" +
		"描述:                                 " + name + "\n" +
		"已启用:                               " + enabled + "\n" +
		"方向:                                 " + direction + "\n" +
		"配置文件:                             " + profiles + "\n" +
		"分组:                                 \n" +
		"本地 IP:                              任何\n" +
		"远程 IP:                              LocalSubnet\n" +
		"协议:                                 " + proto + "\n" +
		"本地端口: 　　                          " + ports + "\n" +
		"远程端口: 　　                          任何\n" +
		"边缘遍历:                              否\n" +
		"程序:                                  " + program + "\n" +
		"接口类型:                              任何\n" +
		"安全:                                  NotRequired\n" +
		"规则源:                                本地设置\n" +
		"操作:                                  " + action + "\n"
}

func zhRules(rules ...string) string { return "\n" + strings.Join(rules, "") + "确定。\n" }

func enRule(name, enabled, direction, profiles, proto, ports, program, action string) string {
	return "\nRule Name:                             " + name + "\n" +
		"----------------------------------------------------------------------\n" +
		"Enabled:                               " + enabled + "\n" +
		"Direction:                             " + direction + "\n" +
		"Profiles:                              " + profiles + "\n" +
		"Grouping:                              @FirewallAPI.dll,-28502\n" +
		"LocalIP:                               Any\n" +
		"RemoteIP:                              LocalSubnet\n" +
		"Protocol:                              " + proto + "\n" +
		"LocalPort:                             " + ports + "\n" +
		"RemotePort:                            Any\n" +
		"Edge traversal:                        No\n" +
		"Program:                               " + program + "\n" +
		"Interface Types:                       Any\n" +
		"Security:                              NotRequired\n" +
		"Rule Source:                           Local Setting\n" +
		"Action:                                " + action + "\n"
}

func enRules(rules ...string) string { return "\n" + strings.Join(rules, "") + "Ok.\n" }

// zhTCP and zhUDP are the healthy pair on the Chinese Windows.
func zhTCP() string {
	return zhRule("Tailpaw", "是", "入", "域,专用", "TCP", "47474-47475", winTestExe, "允许")
}

func zhUDP() string {
	return zhRule("Tailpaw", "是", "入", "域,专用", "UDP", "47474-47475", winTestExe, "允许")
}

const (
	netstatTCP = `

活动连接

  协议  本地地址          外部地址        状态           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1864
  TCP    0.0.0.0:47474          0.0.0.0:0              LISTENING       4242
  TCP    [::]:47475             [::]:0                 LISTENING       4242
  TCP    127.0.0.1:47475        0.0.0.0:0              LISTENING       999
  TCP    192.168.1.5:49999      20.1.2.3:443           ESTABLISHED     4242
`
	netstatUDP = `

活动连接

  协议  本地地址          外部地址        状态           PID
  UDP    0.0.0.0:47474          *:*                                    4242
  UDP    0.0.0.0:47475          *:*                                    4242
  UDP    0.0.0.0:53             *:*                                    2648
`
	// netstatSilent has the ports bound on the loopback interface only.
	netstatSilent = `
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1864
  TCP    127.0.0.1:47474        0.0.0.0:0              LISTENING       999
`
	// cancelRules are what Windows created on the M0 machine when Cancel
	// was chosen on its prompt: a block rule per protocol, named after the
	// prompt and the program.
	cancelRules = "UDP Query User{EFEE8722-0287-412A-8F0E-2BE9537B1BBC}E:\\workspace\\otherprojects\\tailpaw\\bin\\tailpaw.exe|True|Inbound|Block\r\n" +
		"TCP Query User{345F4F92-DD74-452E-811A-24DD06AA9B85}E:\\workspace\\otherprojects\\tailpaw\\bin\\tailpaw.exe|True|Inbound|Block\r\n"
	noRulesEn = "\nNo rules match the specified criteria.\r\n"
	noRulesZh = "\n没有与指定标准相匹配的规则。\r\n"
)

func runningAgent() agent.ControlStatus {
	return agent.ControlStatus{
		Name: "devbox", Version: "1.0", SSHAddr: "0.0.0.0:47474",
		Device: protocol.DeviceInfo{LAN: protocol.LANInfo{IPs: []string{"192.168.1.5"}}},
	}
}

type wantFinding struct {
	severity, title, detail, fix string
}

// checkFindings wants every wantFinding to be there, and no finding with
// a title from absent.
func checkFindings(t *testing.T, finds []Finding, want []wantFinding, absent []string) {
	t.Helper()
	for _, w := range want {
		f := finding(finds, w.title)
		if f == nil {
			t.Errorf("no finding about %q in %+v", w.title, finds)
			continue
		}
		if f.Severity != w.severity {
			t.Errorf("%q: severity %q, want %q", w.title, f.Severity, w.severity)
		}
		for field, part := range map[string]string{"detail": w.detail, "fix": w.fix} {
			got := map[string]string{"detail": f.Detail, "fix": f.Fix}[field]
			if part != "" && !strings.Contains(got, part) {
				t.Errorf("%q: %s = %q, want it to mention %q", w.title, field, got, part)
			}
		}
	}
	for _, title := range absent {
		if f := finding(finds, title); f != nil {
			t.Errorf("a finding about %q was not wanted: %+v", title, f)
		}
	}
}

func TestDoctorWindows(t *testing.T) {
	allGood := []wantFinding{
		{SeverityOK, "Tailpaw starts at login", winRunValue, ""},
		{SeverityOK, "The agent is running", "192.168.1.5", ""},
		{SeverityOK, "lets the LAN reach Tailpaw", "47474-47475", ""},
	}
	unwanted := []string{"Public", "blocking", "another", "Both the", "Not every port", "does not answer", "is not running"}
	cases := []struct {
		name    string
		opts    func(Options) Options
		extra   []InstallerOption
		setup   func(h *harness)
		want    []wantFinding
		notWant []string
	}{
		{name: "healthy", extra: []InstallerOption{agentOn(runningAgent())}, want: allGood, notWant: unwanted},
		{
			name: "healthy on an English Windows",
			setup: func(h *harness) {
				h.runner.will(winNetshShow).out = enRules(
					enRule("Tailpaw", "Yes", "In", "Domain,Private", "TCP", "47474-47475", winTestExe, "Allow"),
					enRule("Tailpaw", "Yes", "In", "Domain,Private", "UDP", "47474-47475", winTestExe, "Allow"))
			},
			extra: []InstallerOption{agentOn(runningAgent())}, want: allGood, notWant: unwanted,
		},
		{
			name:  "public network with private rules",
			setup: func(h *harness) { h.runner.will(winNetProfiles).out = "WLAN|Public|Internet\r\n" },
			want:  []wantFinding{{SeverityWarn, "set to Public", "WLAN", "--firewall-profile any"}},
		},
		{
			name: "public network the rules cover",
			opts: func(o Options) Options { o.FirewallProfile = "any"; return o },
			setup: func(h *harness) {
				h.runner.will(winNetProfiles).out = "WLAN|Public|Internet\r\n"
				h.runner.will(winNetshShow).out = zhRules(
					zhRule("Tailpaw", "是", "入", "域,专用,公用", "TCP", "47474-47475", winTestExe, "允许"),
					zhRule("Tailpaw", "是", "入", "域,专用,公用", "UDP", "47474-47475", winTestExe, "允许"))
			},
			notWant: []string{"Public"},
		},
		{
			name: "public adapter that carries nothing",
			setup: func(h *harness) {
				h.runner.will(winNetProfiles).out = "vEthernet (WSL)|Public|NoTraffic\r\nWLAN|Private|Internet\r\n"
			},
			notWant: []string{"Public"},
		},
		{
			name:  "bare categories still read",
			setup: func(h *harness) { h.runner.will(winNetProfiles).out = "Public\r\nPrivate\r\n" },
			want:  []wantFinding{{SeverityWarn, "set to Public", "", ""}},
		},
		{
			name:    "no rules",
			setup:   func(h *harness) { h.runner.willErr(winNetshShow, noRulesZh) },
			want:    []wantFinding{{SeverityError, "No firewall rules for Tailpaw", "Cancel", "Allow access"}},
			notWant: []string{"lets the LAN reach"},
		},
		{
			name:    "no rules on an English Windows",
			setup:   func(h *harness) { h.runner.willErr(winNetshShow, noRulesEn) },
			want:    []wantFinding{{SeverityError, "No firewall rules for Tailpaw", "", ""}},
			notWant: []string{"Could not read"},
		},
		{
			name: "unreadable rules",
			setup: func(h *harness) {
				h.runner.will(winNetshShow).out = "\nNom de la règle :                        Tailpaw\n"
			},
			want:    []wantFinding{{SeverityWarn, "Could not read the firewall rules", "", ""}},
			notWant: []string{"No firewall rules"},
		},
		{
			name: "port not listening",
			setup: func(h *harness) {
				h.runner.will(winNetstatTCP).out = netstatSilent
				h.runner.will(winNetstatUDP).out = ""
			},
			want: []wantFinding{
				{SeverityError, "The agent is not running", "Nothing listens on TCP 47474", "agent run"},
				{SeverityWarn, "Not every port is listening: TCP", "TCP 47474, TCP 47475", ""},
				{SeverityWarn, "Not every port is listening: UDP", "UDP 47474, UDP 47475", ""},
			},
		},
		{
			name: "ports bound but nobody answers",
			want: []wantFinding{{SeverityWarn, "does not answer", "control channel", "--data-dir"}},
		},
		{
			name:    "blocked since Cancel was chosen",
			setup:   func(h *harness) { h.runner.will(winProgramCmd).out = cancelRules },
			want:    []wantFinding{{SeverityError, "Windows is blocking tailpaw.exe", "TCP Query User", "Remove-NetFirewallRule"}},
			notWant: []string{"The agent is running"},
		},
		{
			name:  "blocked, with the agent still running",
			extra: []InstallerOption{agentOn(runningAgent())},
			setup: func(h *harness) {
				h.runner.will(winProgramCmd).out = cancelRules
			},
			want:    []wantFinding{{SeverityError, "Windows is blocking tailpaw.exe", "", ""}, {SeverityOK, "The agent is running", "", ""}},
			notWant: []string{"does not answer"},
		},
		{
			name: "a disabled block rule is no threat",
			setup: func(h *harness) {
				h.runner.will(winProgramCmd).out = "TCP Query User{1}|False|Inbound|Block\n"
			},
			notWant: []string{"blocking"},
		},
		{
			name: "autostart starts another copy",
			setup: func(h *harness) {
				h.runKey.values["Tailpaw"] = `conhost.exe --headless "D:\old\tailpaw.exe" agent run`
			},
			want: []wantFinding{{SeverityWarn, "starts another tailpaw", `D:\old\tailpaw.exe`, "tailpaw agent install"}},
		},
		{
			name:    "no autostart",
			setup:   func(h *harness) { delete(h.runKey.values, "Tailpaw") },
			want:    []wantFinding{{SeverityError, "Tailpaw does not start at login", "", "tailpaw agent install"}},
			notWant: []string{"starts at login", "another"},
		},
		{
			name: "rules that block",
			setup: func(h *harness) {
				h.runner.will(winNetshShow).out = zhRules(zhRule("Tailpaw", "是", "入", "专用,公用", "TCP", "任何", winTestExe, "阻止"))
			},
			want:    []wantFinding{{SeverityError, "keeps the LAN out", "TCP rule blocks the program", "tailpaw agent install"}},
			notWant: []string{"lets the LAN reach"},
		},
		{
			name: "rules for another copy",
			setup: func(h *harness) {
				h.runner.will(winNetshShow).out = zhRules(zhRule("Tailpaw", "是", "入", "域,专用", "TCP", "47474-47475", `D:\old\tailpaw.exe`, "允许"))
			},
			want:    []wantFinding{{SeverityError, "keeps the LAN out", "TCP rule is for another copy, D:\\old\\tailpaw.exe", ""}},
			notWant: []string{"lets the LAN reach"},
		},
		{
			name: "rules for other networks than configured",
			setup: func(h *harness) {
				h.runner.will(winNetshShow).out = zhRules(
					zhRule("Tailpaw", "是", "入", "公用", "TCP", "47474-47475", winTestExe, "允许"),
					zhRule("Tailpaw", "是", "入", "公用", "UDP", "47474-47475", winTestExe, "允许"))
			},
			want:    []wantFinding{{SeverityWarn, "differ from this install's settings", "applies to public networks", ""}},
			notWant: []string{"keeps the LAN out"},
		},
		{
			name: "service mode, running",
			opts: func(o Options) Options { o.Mode = ModeService; return o },
			setup: func(h *harness) {
				delete(h.runKey.values, "Tailpaw")
				h.svc.st = ServiceStatus{Exists: true, Running: true, State: "RUNNING", Command: `"C:\Program Files\Tailpaw\tailpaw.exe" agent run`}
			},
			want:    []wantFinding{{SeverityOK, "The Tailpaw service is running", "session 0", ""}},
			notWant: []string{"does not start", "Both the"},
		},
		{
			name: "service mode, stopped",
			opts: func(o Options) Options { o.Mode = ModeService; return o },
			setup: func(h *harness) {
				delete(h.runKey.values, "Tailpaw")
				h.svc.st = ServiceStatus{Exists: true, State: "STOPPED", Command: `"C:\Program Files\Tailpaw\tailpaw.exe" agent run`}
			},
			want: []wantFinding{{SeverityError, "The Tailpaw service is not running", "STOPPED", "Start-Service Tailpaw"}},
		},
		{
			name: "service mode, not registered",
			opts: func(o Options) Options { o.Mode = ModeService; return o },
			setup: func(h *harness) {
				delete(h.runKey.values, "Tailpaw")
			},
			want: []wantFinding{{SeverityError, "The Tailpaw service is not registered", "", "tailpaw agent install as administrator"}},
		},
		{
			name: "both autostart and service",
			opts: func(o Options) Options { return o },
			setup: func(h *harness) {
				h.svc.st = ServiceStatus{Exists: true, Running: true, State: "RUNNING"}
			},
			want: []wantFinding{{SeverityWarn, "Both the autostart entry and the service", "", "tailpaw agent uninstall"}},
		},
		{
			name:  "agent on another port",
			extra: []InstallerOption{agentOn(func() agent.ControlStatus { st := runningAgent(); st.SSHAddr = "0.0.0.0:47480"; return st }())},
			want:  []wantFinding{{SeverityWarn, "listens on another port", "TCP 47480", ""}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{Exe: winTestExe}
			if tc.opts != nil {
				opts = tc.opts(opts)
			}
			in, h := newInstaller(t, "windows", opts, tc.extra...)
			h.runKey.values["Tailpaw"] = winRunValue
			h.runner.will(winNetshShow).out = zhRules(zhTCP(), zhUDP())
			h.runner.will(winNetstatTCP).out = netstatTCP
			h.runner.will(winNetstatUDP).out = netstatUDP
			h.runner.will(winNetProfiles).out = "WLAN|Private|Internet\r\n"
			h.runner.will(winProgramCmd).out = "Tailpaw|True|Inbound|Allow\nTailpaw|True|Inbound|Allow\n"
			if tc.setup != nil {
				tc.setup(h)
			}
			finds, err := in.session(context.Background()).doctor()
			if err != nil {
				t.Fatalf("doctor: %v", err)
			}
			for _, f := range finds {
				if f.Severity != SeverityOK && f.Severity != SeverityWarn && f.Severity != SeverityError {
					t.Errorf("%+v has a severity that is none of the three", f)
				}
				if f.Title == "" {
					t.Errorf("%+v has no title", f)
				}
			}
			checkFindings(t, finds, tc.want, tc.notWant)
		})
	}
	// The healthy case is all right in every respect, which the table
	// above can only spot check.
	t.Run("healthy has nothing else to report", func(t *testing.T) {
		in, h := newInstaller(t, "windows", Options{Exe: winTestExe}, agentOn(runningAgent()))
		h.runKey.values["Tailpaw"] = winRunValue
		h.runner.will(winNetshShow).out = zhRules(zhTCP(), zhUDP())
		h.runner.will(winNetstatTCP).out = netstatTCP
		h.runner.will(winNetstatUDP).out = netstatUDP
		h.runner.will(winNetProfiles).out = "WLAN|Private|Internet\r\n"
		h.runner.will(winProgramCmd).out = "Tailpaw|True|Inbound|Allow\nTailpaw|True|Inbound|Allow\n"
		finds, err := Doctor(context.Background(), Options{Exe: winTestExe}, withGOOS("windows"), WithRunner(h.runner),
			WithRunKey(h.runKey), WithServices(h.svc), WithDialControl(in.dial))
		if err != nil {
			t.Fatal(err)
		}
		if got := severityCounts(finds); !reflect.DeepEqual(got, map[string]int{SeverityOK: 3}) {
			t.Fatalf("findings = %+v", finds)
		}
	})
}

// TestParseNetshRules reads a block captured verbatim from the M0 machine.
func TestParseNetshRules(t *testing.T) {
	raw := "\n规则名称: tailpaw\n" +
		"----------------------------------------------------------------------\n" +
		"描述: tailpaw\n" +
		"已启用: 是\n" +
		"方向: 入\n" +
		"配置文件: 专用,公用\n" +
		"分组: \n" +
		"本地 IP: 任何\n" +
		"远程 IP: 任何\n" +
		"协议: UDP\n" +
		"本地端口: 　 任何\n" +
		"远程端口: 　 　 任何\n" +
		"边缘遍历: 否\n" +
		"程序: E:\\workspace\\otherprojects\\tailpaw\\bin\\tailpaw.exe\n" +
		"接口类型: 任何\n" +
		"安全: NotRequired\n" +
		"规则源: 本地设置\n" +
		"操作: 阻止\n" +
		"确定。\n"
	rules, err := parseNetshRules(raw)
	want := []fwRule{{
		Name: "tailpaw", Enabled: true, Direction: "in", Profiles: []string{"private", "public"},
		Protocol: "UDP", LocalPort: "any", Action: "block", Program: `E:\workspace\otherprojects\tailpaw\bin\tailpaw.exe`,
	}}
	if err != nil || !reflect.DeepEqual(rules, want) {
		t.Fatalf("parseNetshRules = %+v, %v, want %+v", rules, err, want)
	}
	for _, none := range []string{noRulesEn, noRulesZh} {
		if _, err := parseNetshRules(none); err == nil || !isNoRulesMatch(none) {
			t.Errorf("%q is not read as no rules: %v", none, err)
		}
	}
	if _, err := parseNetshRules("Regelname:                             Tailpaw\n"); err == nil {
		t.Error("output in an unknown language was not refused")
	}
}

func TestParseNetstat(t *testing.T) {
	// Every port bound on a real interface is listed; what is bound on
	// the loopback interface alone is not.
	if got := parseNetstat(netstatTCP); !reflect.DeepEqual(got, map[int]bool{135: true, 47474: true, 47475: true}) {
		t.Errorf("TCP ports = %v", got)
	}
	if got := parseNetstat(netstatUDP); !reflect.DeepEqual(got, map[int]bool{47474: true, 47475: true, 53: true}) {
		t.Errorf("UDP ports = %v", got)
	}
	if got := parseNetstat(netstatSilent); !reflect.DeepEqual(got, map[int]bool{135: true}) {
		t.Errorf("TCP ports = %v, want 135 alone: 47474 is on the loopback interface", got)
	}
}

func TestParseNetProfiles(t *testing.T) {
	out := "WLAN|Public|Internet\r\nMihomo|Public|Internet\r\nTailscale|Private|NoTraffic\r\n\r\n"
	got := parseNetProfiles(out)
	want := []netProfile{{"WLAN", "Public", "Internet"}, {"Mihomo", "Public", "Internet"}, {"Tailscale", "Private", "NoTraffic"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseNetProfiles = %+v, want %+v", got, want)
	}
	if active := activeNetProfiles(out); len(active) != 2 {
		t.Errorf("active = %+v, want the two with traffic", active)
	}
	if bare := parseNetProfiles("Public\r\nPrivate\r\n"); len(bare) != 2 || bare[0].category != "Public" {
		t.Errorf("bare categories = %+v", bare)
	}
}

func TestRuleProblems(t *testing.T) {
	o := Options{SSHPort: 47474, RelayPort: 47475, FirewallProfile: FirewallPrivate, Exe: winTestExe}
	pair := func(tcp, udp fwRule) []fwRule { return []fwRule{tcp, udp} }
	good := func(proto string) fwRule {
		return fwRule{Name: "Tailpaw", Enabled: true, Direction: "in", Profiles: []string{"domain", "private"}, Protocol: proto, LocalPort: "47474-47475", Action: "allow", Program: winTestExe}
	}
	cases := []struct {
		name    string
		rules   []fwRule
		blocked bool
		problem string
	}{
		{"the pair", pair(good("TCP"), good("UDP")), false, ""},
		{"a wider range", pair(func() fwRule { r := good("TCP"); r.LocalPort = "47400-47500"; return r }(), good("UDP")), false, ""},
		{"a list", pair(func() fwRule { r := good("TCP"); r.LocalPort = "47474,47475"; return r }(), good("UDP")), false, ""},
		{"tcp missing", []fwRule{good("UDP")}, true, "there is no TCP rule"},
		{"disabled", pair(func() fwRule { r := good("TCP"); r.Enabled = false; return r }(), good("UDP")), true, "TCP rule is disabled"},
		{"other ports", pair(func() fwRule { r := good("TCP"); r.LocalPort = "47474"; return r }(), good("UDP")), true, "TCP rule covers ports 47474, the agent uses 47474-47475"},
		{"other copy", pair(func() fwRule { r := good("TCP"); r.Program = `D:\old\tailpaw.exe`; return r }(), good("UDP")), true, "TCP rule is for another copy, D:\\old\\tailpaw.exe"},
		{"not scoped to a program is fine", pair(func() fwRule { r := good("TCP"); r.Program = "any"; return r }(), good("UDP")), false, ""},
		{"other networks only", pair(func() fwRule { r := good("TCP"); r.Profiles = []string{"public"}; return r }(), good("UDP")), false, "applies to public networks"},
	}
	for _, tc := range cases {
		problems, blocked := ruleProblems(tc.rules, o)
		if blocked != tc.blocked || (tc.problem == "") != (len(problems) == 0) || (tc.problem != "" && !strings.Contains(strings.Join(problems, "; "), tc.problem)) {
			t.Errorf("%s: problems = %q, blocked = %v; want %q, %v", tc.name, problems, blocked, tc.problem, tc.blocked)
		}
	}
}

func TestPortCoversAndProfilesCover(t *testing.T) {
	if !portCovers("any", 47474, 47475) || !portCovers("47474-47475", 47474) || portCovers("47474", 47474, 47475) || portCovers("RPC", 47474) {
		t.Error("portCovers is off")
	}
	if !profilesCover([]string{"any"}, FirewallPrivate) || !profilesCover([]string{"private", "domain"}, FirewallPrivate) || profilesCover([]string{"private"}, FirewallPrivate) {
		t.Error("profilesCover is off")
	}
}
