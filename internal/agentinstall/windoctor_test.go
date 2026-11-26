package agentinstall

import (
	"context"
	"io/fs"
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
			name:    "public network with private rules",
			setup:   func(h *harness) { h.runner.will(winNetProfiles).out = "WLAN|Public|Internet\r\n" },
			want:    []wantFinding{{SeverityError, "keeps the LAN out", "on public ones (WLAN)", "--firewall-profile any"}},
			notWant: []string{"lets the LAN reach", "set to Public"},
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
			// The M6 machine as it was: rules Windows made when its
			// prompt was answered Allow access, private and public and
			// for any port, on a machine whose networks are Public. They
			// differ from what an install makes by default, and they are
			// what that machine needs: replacing them, as the finding used
			// to advise, is what would keep the LAN out.
			name: "rules wider than the setting, on the network they cover",
			setup: func(h *harness) {
				h.runner.will(winNetProfiles).out = "WLAN|Public|Internet\r\nMihomo|Public|Internet\r\nTailscale|Private|NoTraffic\r\n"
				h.runner.will(winNetshShow).out = zhRules(
					zhRule("tailpaw", "是", "入", "专用,公用", "TCP", "任何", winTestExe, "允许"),
					zhRule("tailpaw", "是", "入", "专用,公用", "UDP", "任何", winTestExe, "允许"))
			},
			want:    []wantFinding{{SeverityOK, "lets the LAN reach Tailpaw", "on private,public networks", ""}},
			notWant: []string{"differ", "keeps the LAN out"},
		},
		{
			// Rules for private and public networks, asked for with any,
			// on a network that is private: they cover it.
			name: "rules wider than the network needs",
			setup: func(h *harness) {
				h.runner.will(winNetshShow).out = zhRules(
					zhRule("Tailpaw", "是", "入", "专用,公用", "TCP", "47474-47475", winTestExe, "允许"),
					zhRule("Tailpaw", "是", "入", "专用,公用", "UDP", "47474-47475", winTestExe, "允许"))
			},
			want: []wantFinding{{SeverityOK, "lets the LAN reach Tailpaw", "", ""}},
		},
		{
			// One protocol's rule covering the network used to pass for
			// both, and leave discovery unreachable without a word.
			name: "one protocol leaves out the network",
			setup: func(h *harness) {
				h.runner.will(winNetProfiles).out = "WLAN|Public|Internet\r\n"
				h.runner.will(winNetshShow).out = zhRules(
					zhRule("Tailpaw", "是", "入", "域,专用,公用", "TCP", "47474-47475", winTestExe, "允许"),
					zhRule("Tailpaw", "是", "入", "域,专用", "UDP", "47474-47475", winTestExe, "允许"))
			},
			want:    []wantFinding{{SeverityError, "keeps the LAN out", "UDP rule applies to domain,private networks", "--firewall-profile any"}},
			notWant: []string{"TCP rule applies"},
		},
		{
			name: "networks could not be read",
			setup: func(h *harness) {
				h.runner.willErr(winNetProfiles, "powershell is not available\r\n")
				h.runner.will(winNetshShow).out = zhRules(
					zhRule("Tailpaw", "是", "入", "专用,公用", "TCP", "47474-47475", winTestExe, "允许"),
					zhRule("Tailpaw", "是", "入", "专用,公用", "UDP", "47474-47475", winTestExe, "允许"))
			},
			want: []wantFinding{{SeverityWarn, "differ from this install's settings",
				"applies to private,public networks, this install is set to private,domain", ""}},
			notWant: []string{"keeps the LAN out", "this machine is on"},
		},
		{
			name: "public adapter that carries nothing",
			setup: func(h *harness) {
				h.runner.will(winNetProfiles).out = "vEthernet (WSL)|Public|NoTraffic\r\nWLAN|Private|Internet\r\n"
			},
			notWant: []string{"Public"},
		},
		{
			// A private LAN with a public adapter that carries traffic, as
			// with a proxy's TUN or a VPN. Windows holds a rule to the
			// network the traffic came in on, so the LAN gets in through
			// the private one. This used to be an error, worded as the
			// machine being on public networks (Mihomo).
			name: "a private LAN with a public adapter beside it",
			setup: func(h *harness) {
				h.runner.will(winNetProfiles).out = "以太网|Private|Internet\r\nMihomo|Public|Internet\r\n"
			},
			want:    []wantFinding{{SeverityWarn, "lets the LAN in through some of this machine's networks only", "through 以太网 get in, and devices coming through Mihomo are kept out", "--firewall-profile any"}},
			notWant: []string{"keeps the LAN out", "lets the LAN reach"},
		},
		{
			// Two kinds of network and neither named: the rules apply on
			// the private ones, and the finding says so by kind.
			name:    "bare categories still read",
			setup:   func(h *harness) { h.runner.will(winNetProfiles).out = "Public\r\nPrivate\r\n" },
			want:    []wantFinding{{SeverityWarn, "lets the LAN in through some of this machine's networks only", "through private networks get in, and devices coming through public networks are kept out", "--firewall-profile any"}},
			notWant: []string{"keeps the LAN out", "through  "},
		},
		{
			name:    "no rules",
			setup:   func(h *harness) { h.runner.willErr(winNetshShow, noRulesZh) },
			want:    []wantFinding{{SeverityError, "No firewall rules for Tailpaw", "Cancel", "Allow access"}},
			notWant: []string{"lets the LAN reach"},
		},
		{
			// The command a finding names is the one that works on this
			// machine: with the default profile it would make rules that
			// the Public network leaves alone.
			name: "no rules on a public network",
			setup: func(h *harness) {
				h.runner.willErr(winNetshShow, noRulesZh)
				h.runner.will(winNetProfiles).out = "WLAN|Public|Internet\r\n"
			},
			want:    []wantFinding{{SeverityError, "No firewall rules for Tailpaw", "", "tailpaw agent install --firewall-profile any"}},
			notWant: []string{"Run \"tailpaw agent install\" as"},
		},
		{
			name:    "no rules on an English Windows",
			setup:   func(h *harness) { h.runner.willErr(winNetshShow, noRulesEn) },
			want:    []wantFinding{{SeverityError, "No firewall rules for Tailpaw", "", "Run \"tailpaw agent install\" as administrator"}},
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
			// Nothing running is one fact; that its ports are not bound is
			// not another finding, and "stop any other copy" is no advice.
			name: "port not listening",
			setup: func(h *harness) {
				h.runner.will(winNetstatTCP).out = netstatSilent
				h.runner.will(winNetstatUDP).out = ""
			},
			want:    []wantFinding{{SeverityError, "The agent is not running", "Nothing listens on TCP 47474", "Sign out and in again, or start it now"}},
			notWant: []string{"Not every port"},
		},
		{
			// With nothing set up to start it, signing out and in again
			// starts nothing.
			name:  "not running, and nothing starts it",
			setup: func(h *harness) { delete(h.runKey.values, "Tailpaw"); h.runner.will(winNetstatTCP).out = netstatSilent },
			want: []wantFinding{
				{SeverityError, "The agent is not running", "Nothing listens on TCP 47474", "Start it now: \"C:\\Program Files\\Tailpaw\\tailpaw.exe\" agent run. To have it start at sign-in: tailpaw agent install"},
			},
			notWant: []string{"Sign out", "Not every port"},
		},
		{
			name: "not running on a public network, and nothing starts it",
			setup: func(h *harness) {
				delete(h.runKey.values, "Tailpaw")
				h.runner.will(winNetstatTCP).out = netstatSilent
				h.runner.will(winNetProfiles).out = "WLAN|Public|Internet\r\n"
			},
			want: []wantFinding{
				{SeverityError, "Tailpaw does not start at login", "", "tailpaw agent install --firewall-profile any"},
				{SeverityError, "The agent is not running", "", "To have it start at sign-in: tailpaw agent install --firewall-profile any"},
			},
			notWant: []string{"Sign out"},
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
			// Rules for Public networks only, on a machine whose network
			// is Private: they leave out the one network it is on.
			name: "rules for other networks than the machine is on",
			setup: func(h *harness) {
				h.runner.will(winNetshShow).out = zhRules(
					zhRule("Tailpaw", "是", "入", "公用", "TCP", "47474-47475", winTestExe, "允许"),
					zhRule("Tailpaw", "是", "入", "公用", "UDP", "47474-47475", winTestExe, "允许"))
			},
			want:    []wantFinding{{SeverityError, "keeps the LAN out", "on private ones (WLAN)", "--firewall-profile any"}},
			notWant: []string{"lets the LAN reach"},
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
			want: []wantFinding{{SeverityError, "The Tailpaw service is not registered", "", "tailpaw agent install --mode service as administrator"}},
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
		{
			// The service is up, and its agent answers only those who may
			// read its data directory, SYSTEM and administrators. From a
			// window that is not an administrator's that is nobody: said as
			// so, with how to ask again, not as an agent that does not
			// answer.
			name: "the service is up, but not this account's to ask",
			opts: func(o Options) Options { o.Mode = ModeService; return o },
			setup: func(h *harness) {
				h.svc.st = ServiceStatus{Exists: true, Running: true, State: "RUNNING", Command: `"C:\Program Files\Tailpaw\tailpaw.exe" agent run --data-dir C:\ProgramData\tailpaw\agent`}
				h.dialErr = fs.ErrPermission
			},
			want: []wantFinding{
				{SeverityOK, "The Tailpaw service is running", "", ""},
				// Where the endpoint is, and where what the service
				// reports can be read without asking it.
				{SeverityWarn, "not this account's to ask", `C:\ProgramData\tailpaw\agent\agent.log`, "tailpaw agent doctor --mode service"},
			},
			notWant: []string{"does not answer"},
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

// TestRuleProblems feeds ruleProblems the rules of a machine whose networks
// could be read, and of one whose could not.
func TestRuleProblems(t *testing.T) {
	o := Options{SSHPort: 47474, RelayPort: 47475, FirewallProfile: FirewallPrivate, Exe: winTestExe}
	pair := func(tcp, udp fwRule) []fwRule { return []fwRule{tcp, udp} }
	good := func(proto string) fwRule {
		return fwRule{Name: "Tailpaw", Enabled: true, Direction: "in", Profiles: []string{"domain", "private"}, Protocol: proto, LocalPort: "47474-47475", Action: "allow", Program: winTestExe}
	}
	// onPublic is a machine on a Public network; unknown is one whose
	// networks could not be read, where the install's setting stands in.
	onPublic := firewallNeed{profile: FirewallPrivate, kinds: []netKind{{category: "public", connections: []string{"WLAN"}}}}
	unknown := firewallNeed{profile: FirewallPrivate}
	// A private LAN with a public adapter as well, as with a proxy's or a
	// VPN's: Windows holds the rules to the network the traffic came in
	// on, so the LAN gets in through the private one.
	mixed := firewallNeed{profile: FirewallPrivate, kinds: []netKind{
		{category: "private", connections: []string{"以太网"}}, {category: "public", connections: []string{"Mihomo"}},
	}}
	publicOnly := func(proto string) fwRule { r := good(proto); r.Profiles = []string{"public"}; return r }
	cases := []struct {
		name     string
		rules    []fwRule
		need     firewallNeed
		blocked  bool
		networks bool
		problem  string
		// letIn and leftOut are the connections the LAN gets in through and
		// is kept out through, when the rules do both.
		letIn, leftOut string
	}{
		{"the pair", pair(good("TCP"), good("UDP")), unknown, false, false, "", "", ""},
		{"a wider range", pair(func() fwRule { r := good("TCP"); r.LocalPort = "47400-47500"; return r }(), good("UDP")), unknown, false, false, "", "", ""},
		{"a list", pair(func() fwRule { r := good("TCP"); r.LocalPort = "47474,47475"; return r }(), good("UDP")), unknown, false, false, "", "", ""},
		{"tcp missing", []fwRule{good("UDP")}, unknown, true, false, "there is no TCP rule", "", ""},
		{"disabled", pair(func() fwRule { r := good("TCP"); r.Enabled = false; return r }(), good("UDP")), unknown, true, false, "TCP rule is disabled", "", ""},
		{"other ports", pair(func() fwRule { r := good("TCP"); r.LocalPort = "47474"; return r }(), good("UDP")), unknown, true, false, "TCP rule covers ports 47474, the agent uses 47474-47475", "", ""},
		{"other copy", pair(func() fwRule { r := good("TCP"); r.Program = `D:\old\tailpaw.exe`; return r }(), good("UDP")), unknown, true, false, "TCP rule is for another copy, D:\\old\\tailpaw.exe", "", ""},
		{"not scoped to a program is fine", pair(func() fwRule { r := good("TCP"); r.Program = "any"; return r }(), good("UDP")), unknown, false, false, "", "", ""},
		// Without the networks, rules that differ from the setting are
		// only said to differ: whether they keep the LAN out is not known.
		{"other networks than the setting, networks unknown", pair(otherNetworks("TCP"), otherNetworks("UDP")), unknown, false, true,
			"applies to private,public networks, this install is set to private,domain", "", ""},
		{"mixed faults, networks unknown", pair(func() fwRule { r := good("TCP"); r.Enabled = false; return r }(), otherNetworks("UDP")), unknown, true, false,
			"UDP rule applies to private,public networks", "", ""},
		// With them, the rules are held to the machine.
		{"the pair, on a public network", pair(good("TCP"), good("UDP")), onPublic, true, true,
			"TCP rule applies to domain,private networks, but this machine is on public ones (WLAN)", "", ""},
		{"the pair, only udp lacking", pair(func() fwRule { r := good("TCP"); r.Profiles = []string{"any"}; return r }(), good("UDP")), onPublic, true, true, "UDP rule applies to domain,private networks", "", ""},
		{"wider than the setting, on the network they cover", pair(otherNetworks("TCP"), otherNetworks("UDP")), onPublic, false, false, "", "", ""},
		// A stale rule beside a good one is named, and keeps nothing out.
		{"a disabled rule beside a good one", []fwRule{func() fwRule { r := otherNetworks("TCP"); r.Enabled = false; return r }(), otherNetworks("UDP"), otherNetworks("TCP")}, onPublic, false, false, "TCP rule is disabled", "", ""},
		{"a rule for another copy beside a good one", []fwRule{otherNetworks("TCP"), otherNetworks("UDP"), func() fwRule { r := otherNetworks("TCP"); r.Program = `D:\old\tailpaw.exe`; return r }()}, onPublic, false, false, "TCP rule is for another copy", "", ""},
		// The default pair on a private LAN with a public adapter: the LAN
		// gets in through the private one. This used to be an error, worded
		// as the machine being on public networks (Mihomo).
		{"the default pair, a private LAN and a public adapter", pair(good("TCP"), good("UDP")), mixed, false, false, "", "以太网", "Mihomo"},
		{"for public networks only, a private LAN and a public adapter", pair(publicOnly("TCP"), publicOnly("UDP")), mixed, false, false, "", "Mihomo", "以太网"},
		// Each protocol lets traffic in on a network of its own: no network
		// has both, so nothing gets in, and the rules say which is where.
		{"let in on one network by TCP only", pair(good("TCP"), publicOnly("UDP")), mixed, true, true, "UDP rule does not apply on private networks (以太网)", "", ""},
		{"every network let in", pair(otherNetworks("TCP"), otherNetworks("UDP")), mixed, false, false, "", "", ""},
	}
	for _, tc := range cases {
		st := ruleProblems(tc.rules, o, tc.need)
		problems, blocked, networksOnly := st.problems, st.blocked, st.networksOnly
		if blocked != tc.blocked || networksOnly != tc.networks || (tc.problem == "") != (len(problems) == 0) || (tc.problem != "" && !strings.Contains(strings.Join(problems, "; "), tc.problem)) {
			t.Errorf("%s: problems = %q, blocked = %v, networksOnly = %v; want %q, %v, %v", tc.name, problems, blocked, networksOnly, tc.problem, tc.blocked, tc.networks)
		}
		if letIn, leftOut := strings.Join(st.letIn, ","), strings.Join(st.partial, ","); letIn != tc.letIn || leftOut != tc.leftOut {
			t.Errorf("%s: let in through %q and kept out through %q; want %q and %q", tc.name, letIn, leftOut, tc.letIn, tc.leftOut)
		}
	}
}

// otherNetworks is a healthy rule for proto that applies to Private and
// Public networks: not what the default install makes, and what a machine on
// a Public network needs.
func otherNetworks(proto string) fwRule {
	return fwRule{Name: "Tailpaw", Enabled: true, Direction: "in", Profiles: []string{"private", "public"}, Protocol: proto, LocalPort: "47474-47475", Action: "allow", Program: winTestExe}
}

// TestFirewallNeed checks what the rules are held to: the networks the
// machine is on when PowerShell said which, and the install's setting
// otherwise.
func TestFirewallNeed(t *testing.T) {
	ask := func(script func(h *harness)) firewallNeed {
		in, h := newInstaller(t, "windows", Options{Exe: winTestExe})
		script(h)
		return in.session(context.Background()).firewallNeed()
	}
	need := ask(func(h *harness) {
		h.runner.will(winNetProfiles).out = "WLAN|Public|Internet\r\nMihomo|Public|Internet\r\nTailscale|Private|NoTraffic\r\n"
	})
	if want := "public"; need.categories() != want {
		t.Errorf("categories = %q, want %q: the adapter that carries nothing says nothing", need.categories(), want)
	}
	if got := strings.Join(need.names("public"), " "); got != "WLAN Mihomo" {
		t.Errorf("public connections = %q", got)
	}
	need = ask(func(h *harness) {
		h.runner.will(winNetProfiles).out = "以太网|DomainAuthenticated|Internet\r\nWLAN|Public|LocalNetwork\r\n"
	})
	if want := "domain,public"; need.categories() != want {
		t.Errorf("categories = %q, want %q", need.categories(), want)
	}
	if got := need.networkFault("TCP rule", []string{"private"}); !strings.Contains(got, "on domain,public ones (以太网, WLAN)") {
		t.Errorf("network fault = %q", got)
	}
	for _, tc := range []struct {
		name   string
		script func(h *harness)
	}{
		{"powershell did not run", func(h *harness) { h.runner.willErr(winNetProfiles, "") }},
		{"nothing connected", func(h *harness) { h.runner.will(winNetProfiles).out = "vEthernet (WSL)|Public|NoTraffic\r\n" }},
		{"no networks", func(h *harness) { h.runner.will(winNetProfiles).out = "\r\n" }},
	} {
		if need := ask(tc.script); len(need.kinds) != 0 || need.profile != FirewallPrivate {
			t.Errorf("%s: need = %+v, want the install's setting to stand in", tc.name, need)
		}
	}
	unknown := firewallNeed{profile: FirewallPrivate}
	if got := unknown.networkFault("TCP rule", []string{"public"}); !strings.Contains(got, "this install is set to private,domain") {
		t.Errorf("network fault without the networks = %q", got)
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
