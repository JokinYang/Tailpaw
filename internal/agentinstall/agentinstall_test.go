package agentinstall

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"testing"
)

func TestNewRejectsWhatItCannotMakeSenseOf(t *testing.T) {
	cases := []struct {
		name string
		opts Options
		goos string
		want string
	}{
		{"unknown mode", Options{Mode: "system", Exe: winTestExe}, "windows", `mode "system"`},
		{"port out of range", Options{SSHPort: 70000, Exe: winTestExe}, "windows", "SSH port 70000"},
		{"negative port", Options{RelayPort: -1, Exe: winTestExe}, "windows", "relay port -1"},
		{"relay below SSH", Options{SSHPort: 47475, RelayPort: 47474, Exe: winTestExe}, "windows", "above the relay port"},
		{"unknown profile", Options{FirewallProfile: "guest", Exe: winTestExe}, "windows", `firewall profile "guest"`},
		{"any mixed with others", Options{FirewallProfile: "any,private", Exe: winTestExe}, "windows", "any goes alone"},
		{"empty profile list", Options{FirewallProfile: ",", Exe: winTestExe}, "windows", "nothing in it"},
		{"relative exe", Options{Exe: `tailpaw.exe`}, "windows", "absolute path"},
		{"unix exe for windows", Options{Exe: "/usr/bin/tailpaw"}, "windows", "absolute path"},
		{"windows exe for linux", Options{Exe: `C:\tailpaw.exe`}, "linux", "absolute path"},
		{"service user with a space", Options{Mode: ModeService, ServiceUser: "a b", Exe: linTestExe}, "linux", `service user "a b"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(tc.opts, withGOOS(tc.goos))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New() error = %v, want one mentioning %q", err, tc.want)
			}
		})
	}
}

func TestNewRefusesPlatformsItCannotInstallOn(t *testing.T) {
	_, err := New(Options{Exe: "/opt/tailpaw"}, withGOOS("freebsd"))
	if !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("New() error = %v, want ErrUnsupportedPlatform", err)
	}
}

func TestNewFillsTheDefaults(t *testing.T) {
	for goos, exe := range map[string]string{"windows": winTestExe, "linux": linTestExe, "darwin": macTestExe} {
		in, _ := newInstaller(t, goos, Options{Exe: exe})
		o := in.opts
		if o.Mode != ModeUser || o.SSHPort != 47474 || o.RelayPort != 47475 || o.FirewallProfile != "private,domain" || o.Exe != exe {
			t.Errorf("%s: defaults gave %+v", goos, o)
		}
		if o.ports() != "47474-47475" {
			t.Errorf("%s: ports = %q", goos, o.ports())
		}
		if (in.AutostartCommand() == "") != (goos != "windows") {
			t.Errorf("%s: AutostartCommand = %q", goos, in.AutostartCommand())
		}
	}
	single, _ := newInstaller(t, "linux", Options{Exe: linTestExe, SSHPort: 47474, RelayPort: 47474})
	if single.opts.ports() != "47474" || single.opts.ufwPorts() != "47474" {
		t.Errorf("one port: ports = %q, ufwPorts = %q", single.opts.ports(), single.opts.ufwPorts())
	}
	if got := (Options{SSHPort: 47474, RelayPort: 47475}).ufwPorts(); got != "47474:47475" {
		t.Errorf("ufw range = %q", got)
	}
}

func TestNewResolvesTheRunningExecutable(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("only the platforms with backends")
	}
	in, err := New(Options{})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	if !isAbs(in.goos, in.opts.Exe) || !strings.Contains(in.opts.Exe, "test") {
		t.Fatalf("Exe = %q, want the test binary's absolute path", in.opts.Exe)
	}
}

func TestProfileNormalization(t *testing.T) {
	cases := map[string]string{
		"":                      FirewallPrivate,
		"any":                   FirewallAny,
		"ANY":                   FirewallAny,
		" Domain , Private ":    "domain,private",
		"private,private":       "private",
		"public,private,domain": FirewallAny,
	}
	for given, want := range cases {
		got, err := normalizeProfile(given)
		if err != nil || got != want {
			t.Errorf("normalizeProfile(%q) = %q, %v; want %q", given, got, err, want)
		}
	}
}

func TestCommandLine(t *testing.T) {
	cases := []struct{ got, want string }{
		{CommandLine("systemctl", "--user", "enable", "--now", "tailpaw"), `systemctl --user enable --now tailpaw`},
		{CommandLine("netsh", "advfirewall", "firewall", "add", "rule", `name=Tailpaw`, `program="C:\Program Files\Tailpaw\tailpaw.exe"`),
			`netsh advfirewall firewall add rule name=Tailpaw program="C:\Program Files\Tailpaw\tailpaw.exe"`},
		{CommandLine("powershell", "-NoProfile", "-Command", "Get-NetConnectionProfile | ForEach-Object { $_.Name }"),
			`powershell -NoProfile -Command "Get-NetConnectionProfile | ForEach-Object { $_.Name }"`},
		{CommandLine("echo", ""), `echo ""`},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("CommandLine = %q, want %q", c.got, c.want)
		}
	}
}

func TestExeOfCommandLine(t *testing.T) {
	cases := map[string]string{
		`conhost.exe --headless "C:\Program Files\Tailpaw\tailpaw.exe" agent run`: `C:\Program Files\Tailpaw\tailpaw.exe`,
		`"C:\Program Files\Tailpaw\tailpaw.exe" agent run`:                        `C:\Program Files\Tailpaw\tailpaw.exe`,
		`C:\Tailpaw\tailpaw.exe agent run`:                                        `C:\Tailpaw\tailpaw.exe`,
		`conhost.exe --headless "C:\Users\O'Brien\Tailpaw\tailpaw.exe" agent run`: `C:\Users\O'Brien\Tailpaw\tailpaw.exe`,
		`/opt/tailpaw/tailpaw agent run`:                                          `/opt/tailpaw/tailpaw`,
		`""`:                                                                      "",
	}
	for line, want := range cases {
		if got := exeOfCommandLine(line); got != want {
			t.Errorf("exeOfCommandLine(%q) = %q, want %q", line, got, want)
		}
	}
}

// TestDryRunDoesNothingAndListsEverything covers the whole matrix: both
// platforms, both modes, installing and uninstalling. Not one probe, let
// alone a command, is consulted, and the plan is complete.
func TestDryRunDoesNothingAndListsEverything(t *testing.T) {
	plans := []struct {
		goos       string
		mode       Mode
		exe        string
		install    int
		uninstall  int
		installHas []string
	}{
		{"windows", ModeUser, winTestExe, 4, 4, []string{winRegAdd, winNetshAdd("TCP", "private,domain"), winNetshAdd("UDP", "private,domain"), winNetshDelete}},
		{"windows", ModeService, winTestExe, 6, 4, []string{winServiceDir, winSCCreate, "sc.exe start Tailpaw", winNetshAdd("TCP", "private,domain")}},
		{"linux", ModeUser, linTestExe, 3, 3, []string{"systemctl --user daemon-reload", "systemctl --user enable --now tailpaw", "ExecStart=/opt/tailpaw/tailpaw agent run"}},
		{"linux", ModeService, linTestExe, 3, 3, []string{"systemctl daemon-reload", "systemctl enable --now tailpaw", "WantedBy=multi-user.target"}},
	}
	for _, p := range plans {
		for what, call := range map[string]func(*Installer, context.Context) (Report, error){
			"install":   (*Installer).Install,
			"uninstall": (*Installer).Uninstall,
		} {
			name := p.goos + "/" + string(p.mode) + "/" + what
			t.Run(name, func(t *testing.T) {
				probes := 0
				in, h := newInstaller(t, p.goos, Options{Exe: p.exe, Mode: p.mode, DryRun: true},
					WithElevated(func() (bool, error) { probes++; return true, nil }))
				rep, err := call(in, context.Background())
				if err != nil {
					t.Fatalf("%s: %v", what, err)
				}
				if probes != 0 || len(h.runner.calls) != 0 || len(h.runKey.ops) != 0 || len(h.svc.ops) != 0 || len(h.fs.files) != 0 || len(h.madeDirs) != 0 {
					t.Fatalf("%s touched the system: %d probes, commands %v, registry %v, service %v, files %v, directories %v",
						what, probes, h.runner.calls, h.runKey.ops, h.svc.ops, h.fs.files, h.madeDirs)
				}
				want := p.install
				if what == "uninstall" {
					want = p.uninstall
				}
				if len(rep.Actions) != want {
					t.Fatalf("%s listed %d steps, want %d: %+v", what, len(rep.Actions), want, rep.Actions)
				}
				var all strings.Builder
				for _, a := range rep.Actions {
					if a.Command == "" || a.Err != "" || a.Skipped != "" || a.Output != "" {
						t.Errorf("%s: %+v is not a clean plan step", what, a)
					}
					all.WriteString(a.Command + "\n")
				}
				if what == "install" {
					for _, part := range p.installHas {
						if !strings.Contains(all.String(), part) {
							t.Errorf("%s: the plan lacks %q:\n%s", what, part, all.String())
						}
					}
				}
				if len(rep.Notes) == 0 {
					t.Errorf("%s: a dry run says nothing about what to watch out for", what)
				}
				if rep.Platform != p.goos || rep.Mode != p.mode || rep.Failed() != nil {
					t.Errorf("%s: report = %+v", what, rep)
				}
			})
		}
	}
}

func TestLinuxUserUnitInDryRunIsTheFileThatWouldBeWritten(t *testing.T) {
	ctx := context.Background()
	dry, _ := newInstaller(t, "linux", Options{Exe: linTestExe, DryRun: true})
	rep, err := dry.Install(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := "cat > '/home/dev/.config/systemd/user/tailpaw.service' <<'EOF'\n" + userUnit + "EOF"
	if rep.Actions[0].Command != want {
		t.Fatalf("dry run command = %q, want %q", rep.Actions[0].Command, want)
	}
	real, h := newInstaller(t, "linux", Options{Exe: linTestExe})
	if _, err := real.Install(ctx); err != nil {
		t.Fatal(err)
	}
	if string(h.fs.files["/home/dev/.config/systemd/user/tailpaw.service"]) != userUnit {
		t.Fatalf("written unit = %q", h.fs.files["/home/dev/.config/systemd/user/tailpaw.service"])
	}
}

func TestReportAndFindingsJSON(t *testing.T) {
	rep := Report{Platform: "windows", Mode: ModeUser, Actions: []Action{{Title: "t", Command: "c", Err: "e"}}, Notes: []string{"n"}}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"platform":"windows","mode":"user","actions":[{"title":"t","command":"c","error":"e"}],"notes":["n"]}`
	if string(b) != want {
		t.Errorf("Report JSON = %s, want %s", b, want)
	}
	if failed := rep.Failed(); len(failed) != 1 || failed[0].Err != "e" {
		t.Errorf("Failed() = %+v", failed)
	}
	st := Status{Mode: ModeUser, Details: []string{"d"}}
	b, _ = json.Marshal(st)
	if string(b) != `{"mode":"user","autostart":false,"service_running":false,"firewall_rules":false,"details":["d"]}` {
		t.Errorf("Status JSON = %s", b)
	}
	b, _ = json.Marshal(Finding{Severity: SeverityWarn, Title: "t", Detail: "d", Fix: "f"})
	if string(b) != `{"severity":"warn","title":"t","detail":"d","fix":"f"}` {
		t.Errorf("Finding JSON = %s", b)
	}
}
