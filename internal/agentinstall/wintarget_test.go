package agentinstall

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The Windows logic, tested on any host: every step ends in a fake.

const (
	winRunValue    = `conhost.exe --headless "C:\Program Files\Tailpaw\tailpaw.exe" agent run`
	winRegAdd      = `reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v Tailpaw /t REG_SZ /d "conhost.exe --headless \"C:\Program Files\Tailpaw\tailpaw.exe\" agent run" /f`
	winRegDelete   = `reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v Tailpaw /f`
	winNetshDelete = `netsh advfirewall firewall delete rule name=Tailpaw`
	winNetshShow   = `netsh advfirewall firewall show rule name=Tailpaw verbose`
	// winServiceDataDir is where the service keeps its data when nobody
	// said: ServiceDataDir, which spells ProgramData the same on every host.
	winServiceDataDir = `C:\ProgramData\tailpaw\agent`
	winSCCreate       = `sc.exe create Tailpaw binPath= "\"C:\Program Files\Tailpaw\tailpaw.exe\" agent run --data-dir C:\ProgramData\tailpaw\agent" start= delayed-auto DisplayName= "Tailpaw Agent"`
	winSCConfig       = `sc.exe config Tailpaw binPath= "\"C:\Program Files\Tailpaw\tailpaw.exe\" agent run --data-dir C:\ProgramData\tailpaw\agent" start= delayed-auto`
	// winServiceDir is what gives the service's data directory to SYSTEM
	// and the administrators alone.
	winServiceDir  = `icacls "C:\ProgramData\tailpaw\agent" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"`
	winNetstatTCP  = "netstat -ano -p tcp"
	winNetstatUDP  = "netstat -ano -p udp"
	winNetProfiles = `powershell -NoProfile -Command "Get-NetConnectionProfile | ForEach-Object { '{0}|{1}|{2}' -f $_.InterfaceAlias, $_.NetworkCategory, $_.IPv4Connectivity }"`
	winProgramCmd  = `powershell -NoProfile -Command "Get-NetFirewallApplicationFilter -Program '*tailpaw.exe' -ErrorAction SilentlyContinue | Get-NetFirewallRule | ForEach-Object { '{0}|{1}|{2}|{3}' -f $_.Name, $_.Enabled, $_.Direction, $_.Action }; exit 0"`
)

func winNetshAdd(protocol, profile string) string {
	return `netsh advfirewall firewall add rule name=Tailpaw dir=in action=allow protocol=` + protocol +
		` localport=47474-47475 program="C:\Program Files\Tailpaw\tailpaw.exe" remoteip=localsubnet profile=` + profile
}

func TestWindowsAutostartValue(t *testing.T) {
	for exe, want := range map[string]string{
		winTestExe:               winRunValue,
		`C:\Tailpaw\tailpaw.exe`: `conhost.exe --headless "C:\Tailpaw\tailpaw.exe" agent run`,
	} {
		in, _ := newInstaller(t, "windows", Options{Exe: exe})
		if got := in.AutostartCommand(); got != want {
			t.Errorf("AutostartCommand(%s) = %q, want %q", exe, got, want)
		}
	}
	service, _ := newInstaller(t, "windows", Options{Exe: winTestExe, Mode: ModeService})
	if service.AutostartCommand() != "" {
		t.Error("service mode has an autostart command")
	}
}

func TestWindowsUserModeInstallNeedsNoAdministrator(t *testing.T) {
	in, h := newInstaller(t, "windows", Options{Exe: winTestExe}, WithElevated(elevated(false)))
	rep, err := in.Install(context.Background())
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if got := h.runKey.values["Tailpaw"]; got != winRunValue {
		t.Errorf("Run value = %q, want %q", got, winRunValue)
	}
	// Nothing is changed without an administrator. What the networks are
	// may be asked, to say which ones the rules would leave out: asking
	// changes nothing, and is the only command run.
	for _, c := range h.runner.calls {
		if c != winNetProfiles {
			t.Errorf("a command other than the question about the networks ran without an administrator: %q", c)
		}
	}
	if len(rep.Failed()) != 0 {
		t.Errorf("nothing failed without being a note: %+v", rep.Failed())
	}
	var skipped []Action
	for _, a := range rep.Actions {
		if a.Skipped != "" {
			skipped = append(skipped, a)
		}
	}
	if len(skipped) != 2 || !strings.Contains(skipped[0].Skipped, "administrator") {
		t.Fatalf("firewall steps = %+v, want two skipped for want of an administrator", skipped)
	}
	notes := strings.Join(rep.Notes, "\n")
	for _, word := range []string{"Allow access", "Cancel", "block"} {
		if !strings.Contains(notes, word) {
			t.Errorf("the notes do not mention %q:\n%s", word, notes)
		}
	}
}

func TestWindowsFirewallCommandsAreExact(t *testing.T) {
	for _, tc := range []struct{ given, want string }{{"", "private,domain"}, {"any", "any"}} {
		in, h := newInstaller(t, "windows", Options{Exe: winTestExe, Mode: ModeService, FirewallProfile: tc.given}, WithElevated(elevated(true)))
		if _, err := in.Install(context.Background()); err != nil {
			t.Fatalf("profile %q: %v", tc.given, err)
		}
		var netsh []string
		for _, c := range h.runner.calls {
			if strings.HasPrefix(c, "netsh ") {
				netsh = append(netsh, c)
			}
		}
		// The old pair goes first, so that installing again leaves one.
		want := []string{winNetshDelete, winNetshAdd("TCP", tc.want), winNetshAdd("UDP", tc.want)}
		if !reflect.DeepEqual(netsh, want) {
			t.Errorf("profile %q: netsh = %q, want %q", tc.given, netsh, want)
		}
		// As passed: the program is one argument, quotes and all, which is
		// the form netsh's own parser reads back.
		wantArgs := []string{"advfirewall", "firewall", "add", "rule",
			"name=Tailpaw", "dir=in", "action=allow", "protocol=TCP", "localport=47474-47475",
			`program="C:\Program Files\Tailpaw\tailpaw.exe"`, "remoteip=localsubnet", "profile=" + tc.want}
		if got := in.opts.firewallAddArgs("TCP"); !reflect.DeepEqual(got, wantArgs) {
			t.Errorf("profile %q: args = %q, want %q", tc.given, got, wantArgs)
		}
	}
}

// TestWindowsInstallWarnsAboutPublicNetworks is about a machine on a Public
// network, where rules for Private and Domain networks, the default, let
// nothing in. A real install says so for the machine it is on, whether it
// made the rules or, for want of an administrator, left them to the install
// that is still to come; a dry run, which consults nothing, says it in
// general; and with any, which covers every network, there is nothing to
// say.
func TestWindowsInstallWarnsAboutPublicNetworks(t *testing.T) {
	cases := []struct {
		name       string
		profile    string
		dryRun     bool
		elevated   bool
		networks   string
		unreadable bool
		wantNote   string
		notWant    string
	}{
		{"an install, on a public network", "", false, true, "WLAN|Public|Internet\r\n", false, "on a Public network right now (WLAN)", ""},
		{"an install, on a private network", "", false, true, "WLAN|Private|Internet\r\n", false, "", ""},
		{"a dry run, which consults nothing", "", true, true, "", false, "On a Public network these rules let nothing in", ""},
		{"a dry run with any", "any", true, true, "", false, "", ""},
		{"an install with any", "any", false, true, "WLAN|Public|Internet\r\n", false, "", ""},
		// Without an administrator no rule was made, so nothing is kept
		// out yet. What is said is about the install still to come: run
		// as administrator plainly, it would replace the rules Windows
		// makes when answered Allow access, which cover that network.
		{"an install without an administrator, on a public network", "", false, false, "WLAN|Public|Internet\r\n", false,
			"on a Public network right now (WLAN). The rules \"tailpaw agent install\" makes with these settings apply to Private and Domain networks only",
			"so devices on that network cannot discover or reach this one"},
		{"an install without an administrator, on a private network", "", false, false, "WLAN|Private|Internet\r\n", false, "", ""},
		{"an install without an administrator and any", "any", false, false, "WLAN|Public|Internet\r\n", false, "", ""},
		// Nothing is said when the networks could not be read, and the
		// install goes through all the same.
		{"an install without an administrator, networks unreadable", "", false, false, "", true, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in, h := newInstaller(t, "windows", Options{Exe: winTestExe, FirewallProfile: tc.profile, DryRun: tc.dryRun}, WithElevated(elevated(tc.elevated)))
			if tc.unreadable {
				h.runner.willErr(winNetProfiles, "powershell is not available\r\n")
			} else if tc.networks != "" {
				h.runner.will(winNetProfiles).out = tc.networks
			}
			rep, err := in.Install(context.Background())
			if err != nil {
				t.Fatalf("Install: %v", err)
			}
			notes := strings.Join(rep.Notes, "\n")
			if !strings.Contains(notes, tc.wantNote) || (tc.wantNote == "" && strings.Contains(notes, "Public network")) {
				t.Errorf("notes = %q, want %q", rep.Notes, tc.wantNote)
			}
			if tc.notWant != "" && strings.Contains(notes, tc.notWant) {
				t.Errorf("notes say what is not so when no rule was made: %q", rep.Notes)
			}
			if tc.dryRun && h.runner.ran("Get-NetConnectionProfile") {
				t.Errorf("a dry run asked what the networks are: %v", h.runner.calls)
			}
			// What was asked is not among the actions: asking is not doing.
			for _, a := range rep.Actions {
				if strings.Contains(a.Command, "Get-NetConnectionProfile") {
					t.Errorf("the question about the networks is listed as an action: %+v", a)
				}
			}
		})
	}
}

// TestInstallCommandCarriesTheSettings: the install command a finding names
// is for the settings doctor was given. One that named a plain install would
// have had something else installed than what was judged: rules that leave
// out the network, rules for other ports, or an agent that starts on
// another data directory, without its identity and its clients.
func TestInstallCommandCarriesTheSettings(t *testing.T) {
	cases := []struct {
		name     string
		goos     string
		opts     Options
		networks string
		want     string
	}{
		{"nothing given", "windows", Options{}, "WLAN|Private|Internet\r\n", "tailpaw agent install"},
		{"service mode", "windows", Options{Mode: ModeService}, "WLAN|Private|Internet\r\n", "tailpaw agent install --mode service"},
		{"any, on a private network", "windows", Options{FirewallProfile: "any"}, "WLAN|Private|Internet\r\n", "tailpaw agent install --firewall-profile any"},
		// Asked for with the default profile, the command names the one
		// that works on the network the machine is on.
		{"the default profile, on a public network", "windows", Options{}, "WLAN|Public|Internet\r\n", "tailpaw agent install --firewall-profile any"},
		{"other ports", "windows", Options{SSHPort: 50000, RelayPort: 50001}, "WLAN|Private|Internet\r\n", "tailpaw agent install --ssh-port 50000 --relay-port 50001"},
		{
			"everything else, and a data directory with a space in it", "windows",
			Options{Mode: ModeService, FirewallProfile: "any", SSHPort: 50000, RelayPort: 50001, DataDir: `D:\Agent Data`},
			"WLAN|Public|Internet\r\n",
			`tailpaw agent install --mode service --firewall-profile any --ssh-port 50000 --relay-port 50001 --data-dir "D:\Agent Data"`,
		},
		{"nothing given", "linux", Options{Mode: ModeService}, "", "tailpaw agent install --mode service"},
		{"another account for the service", "linux", Options{Mode: ModeService, ServiceUser: "tailpaw"}, "", "tailpaw agent install --mode service --service-user tailpaw"},
		{"another data directory", "linux", Options{DataDir: "/srv/tailpaw/agent"}, "", "tailpaw agent install --data-dir /srv/tailpaw/agent"},
	}
	for _, tc := range cases {
		t.Run(tc.goos+" "+tc.name, func(t *testing.T) {
			opts := tc.opts
			opts.Exe = map[string]string{"windows": winTestExe, "linux": linTestExe}[tc.goos]
			in, h := newInstaller(t, tc.goos, opts)
			if tc.networks != "" {
				h.runner.will(winNetProfiles).out = tc.networks
			}
			if got := in.session(context.Background()).installCommand(); got != tc.want {
				t.Errorf("installCommand() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWindowsServiceModeSequence(t *testing.T) {
	in, h := newInstaller(t, "windows", Options{Exe: winTestExe, Mode: ModeService}, WithElevated(elevated(true)))
	rep, err := in.Install(context.Background())
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	wantOps := []svcOp{
		{"create", "Tailpaw", winTestExe, []string{"agent", "run", "--data-dir", winServiceDataDir}, ServiceConfig{
			DisplayName: "Tailpaw Agent", Description: "Tailpaw Agent: lets enrolled clients debug this device over SSH", DelayedAutoStart: true,
		}},
		{"start", "Tailpaw", "", nil, ServiceConfig{}},
	}
	if !reflect.DeepEqual(h.svc.ops, wantOps) {
		t.Errorf("service changes = %+v, want %+v", h.svc.ops, wantOps)
	}
	var commands []string
	for _, a := range rep.Actions {
		commands = append(commands, a.Command)
	}
	// The service's data directory is made first: the service starts into it.
	wantCommands := []string{winServiceDir, winSCCreate, "sc.exe start Tailpaw", winNetshDelete, winNetshAdd("TCP", "private,domain"), winNetshAdd("UDP", "private,domain")}
	if !reflect.DeepEqual(commands, wantCommands) {
		t.Errorf("commands = %q, want %q", commands, wantCommands)
	}
	if !reflect.DeepEqual(h.madeDirs, []string{winServiceDataDir}) {
		t.Errorf("directories made for the service's data = %q, want %q", h.madeDirs, []string{winServiceDataDir})
	}
	if len(rep.Failed()) != 0 || len(h.runKey.ops) != 0 {
		t.Errorf("failed = %+v, registry = %v", rep.Failed(), h.runKey.ops)
	}
	notes := strings.Join(rep.Notes, "\n")
	// The log is named with Windows's own separator, whichever system
	// examines the installer.
	for _, want := range []string{"session 0", "keeps its data in " + winServiceDataDir, `tailpaw agent pair --data-dir "` + winServiceDataDir + `"`, "Start-Service Tailpaw", winServiceDataDir + `\` + agentLogFile} {
		if !strings.Contains(notes, want) {
			t.Errorf("the notes do not say %q:\n%s", want, rep.Notes)
		}
	}
}

// TestWindowsServiceDataDirectory is the directory the service keeps its
// data in. The service runs as SYSTEM, and its data is where nobody's
// commands look by default: so the service is told the directory in its
// command line, the directory is made before the service starts, and the
// person is told where it is and how to reach the agent through it.
func TestWindowsServiceDataDirectory(t *testing.T) {
	const given = `D:\Tailpaw Service`
	t.Run("a dry run lists it and makes nothing", func(t *testing.T) {
		in, h := newInstaller(t, "windows", Options{Exe: winTestExe, Mode: ModeService, DryRun: true})
		rep, err := in.Install(context.Background())
		if err != nil || len(h.madeDirs) != 0 || len(h.svc.ops) != 0 {
			t.Fatalf("Install = %v, made %q, service changes %v", err, h.madeDirs, h.svc.ops)
		}
		if rep.Actions[0].Command != winServiceDir || len(rep.Actions) != 6 {
			t.Errorf("the plan = %+v, want %q first and six steps", rep.Actions, winServiceDir)
		}
		if notes := strings.Join(rep.Notes, " "); !strings.Contains(notes, "keeps its data in "+winServiceDataDir) {
			t.Errorf("a dry run does not say where the data will be: %q", rep.Notes)
		}
	})
	t.Run("one that was given", func(t *testing.T) {
		in, h := newInstaller(t, "windows", Options{Exe: winTestExe, Mode: ModeService, DataDir: given}, WithElevated(elevated(true)))
		rep, err := in.Install(context.Background())
		if err != nil {
			t.Fatalf("Install: %v", err)
		}
		if !reflect.DeepEqual(h.madeDirs, []string{given}) {
			t.Errorf("made %q, want %q", h.madeDirs, []string{given})
		}
		args := []string{"agent", "run", "--data-dir", given}
		if op := h.svc.ops[0]; !reflect.DeepEqual(op.args, args) {
			t.Errorf("the service was registered with %q, want %q", op.args, args)
		}
		if want := "sc.exe create Tailpaw binPath= \"\\\"C:\\Program Files\\Tailpaw\\tailpaw.exe\\\" agent run --data-dir \\\"D:\\Tailpaw Service\\\"\" start= delayed-auto DisplayName= \"Tailpaw Agent\""; rep.Actions[1].Command != want {
			t.Errorf("create command = %q, want %q", rep.Actions[1].Command, want)
		}
		if notes := strings.Join(rep.Notes, " "); !strings.Contains(notes, "keeps its data in "+given) {
			t.Errorf("notes = %q", rep.Notes)
		}
	})
	t.Run("one that cannot be made stops the install before the service", func(t *testing.T) {
		in, h := newInstaller(t, "windows", Options{Exe: winTestExe, Mode: ModeService}, WithElevated(elevated(true)))
		h.makeDirErr = errors.New("access is denied")
		rep, err := in.Install(context.Background())
		if err == nil || !strings.Contains(err.Error(), winServiceDataDir) || !strings.Contains(err.Error(), "access is denied") {
			t.Fatalf("Install error = %v, want one about the directory", err)
		}
		if len(h.svc.ops) != 0 || len(rep.Failed()) != 1 || rep.Actions[0].Command != winServiceDir {
			t.Errorf("the service changes = %v, failed = %+v", h.svc.ops, rep.Failed())
		}
	})
	t.Run("user mode makes no such directory", func(t *testing.T) {
		in, h := newInstaller(t, "windows", Options{Exe: winTestExe})
		if _, err := in.Install(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(h.madeDirs) != 0 {
			t.Errorf("user mode made %q", h.madeDirs)
		}
	})
}

func TestWindowsServiceModeReinstallPointsTheServiceAtThisExe(t *testing.T) {
	in, h := newInstaller(t, "windows", Options{Exe: winTestExe, Mode: ModeService}, WithElevated(elevated(true)))
	h.svc.st = ServiceStatus{Exists: true, Running: true, State: "RUNNING", Command: `"D:\old\tailpaw.exe" agent run`}
	rep, err := in.Install(context.Background())
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if got := h.svc.verbs(); !reflect.DeepEqual(got, []string{"reconfig"}) {
		t.Errorf("service changes = %v, want a reconfigure alone", got)
	}
	started := false
	for _, a := range rep.Actions {
		if strings.HasPrefix(a.Title, "Start the") {
			started = true
			if a.Skipped != "already running" {
				t.Errorf("start action = %+v, want it skipped as already running", a)
			}
		}
	}
	if !started {
		t.Error("no start step in the plan")
	}
	if want := fmt.Sprintf("%q agent run --data-dir %s", winTestExe, winServiceDataDir); h.svc.st.Command != want {
		t.Errorf("service command = %q, want %q", h.svc.st.Command, want)
	}
}

// TestStartingTheServiceWaitsForWhatIsTrue: the installer waits for the
// manager to report the service running, through the states a start goes
// through. A service still starting is waited for. One that looks stopped
// for an instant right after the start is not believed yet: the manager
// reports the last the service told it, and the new process may not have
// said anything. One that stays stopped has failed, and the install says
// where the reason is.
func TestStartingTheServiceWaitsForWhatIsTrue(t *testing.T) {
	keep := startSettle
	startSettle = 100 * time.Millisecond
	defer func() { startSettle = keep }()

	t.Run("starting, then running", func(t *testing.T) {
		in, h := newInstaller(t, "windows", Options{Exe: winTestExe, Mode: ModeService}, WithElevated(elevated(true)))
		h.svc.onItsWay = []string{"STOPPED", "START_PENDING", "START_PENDING"}
		rep, err := in.Install(context.Background())
		if err != nil || len(rep.Failed()) != 0 {
			t.Fatalf("Install = %v, failed %+v", err, rep.Failed())
		}
	})
	t.Run("stopped for good", func(t *testing.T) {
		in, h := newInstaller(t, "windows", Options{Exe: winTestExe, Mode: ModeService}, WithElevated(elevated(true)))
		h.svc.runningAfterStart = false
		_, err := in.Install(context.Background())
		if err == nil {
			t.Fatal("an install whose service died on its start was called a success")
		}
		for _, want := range []string{"stopped without ever reporting that it runs", winServiceDataDir + `\` + agentLogFile} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("the error does not say %q: %v", want, err)
			}
		}
	})
}

func TestWindowsServiceModeNeedsAnAdministrator(t *testing.T) {
	in, h := newInstaller(t, "windows", Options{Exe: winTestExe, Mode: ModeService}, WithElevated(elevated(false)))
	rep, err := in.Install(context.Background())
	if !errors.Is(err, ErrNotElevated) {
		t.Fatalf("Install error = %v, want ErrNotElevated", err)
	}
	for _, word := range []string{"administrator", "tailpaw agent install"} {
		if !strings.Contains(err.Error(), word) {
			t.Errorf("error %q does not say %q", err, word)
		}
	}
	if len(rep.Actions) != 0 || len(h.svc.ops) != 0 || len(h.runner.calls) != 0 || len(h.runKey.ops) != 0 {
		t.Fatalf("something was done: %+v, %v, %v, %v", rep.Actions, h.svc.ops, h.runner.calls, h.runKey.ops)
	}
}

func TestWindowsServiceThatDoesNotComeUpIsAnError(t *testing.T) {
	in, h := newInstaller(t, "windows", Options{Exe: winTestExe, Mode: ModeService}, WithElevated(elevated(true)))
	h.svc.runningAfterStart = false
	_, err := in.Install(context.Background())
	if err == nil || !strings.Contains(err.Error(), "stopped without ever reporting") || !strings.Contains(err.Error(), "starting the service") {
		t.Fatalf("Install error = %v, want one about the service not reporting in", err)
	}
}

func TestWindowsFirewallFailureIsANote(t *testing.T) {
	in, h := newInstaller(t, "windows", Options{Exe: winTestExe, Mode: ModeService}, WithElevated(elevated(true)))
	h.runner.willErr(winNetshAdd("TCP", "private,domain"), "A specified value is not valid.\r\n")
	rep, err := in.Install(context.Background())
	if err != nil {
		t.Fatalf("Install: a firewall failure is not an error, got %v", err)
	}
	failed := rep.Failed()
	if len(failed) != 1 || failed[0].Command != winNetshAdd("TCP", "private,domain") || failed[0].Output == "" {
		t.Fatalf("failed = %+v", failed)
	}
	if !h.runner.ran(winNetshAdd("UDP", "private,domain")) {
		t.Error("the TCP failure kept the UDP rule from being tried")
	}
	if notes := strings.Join(rep.Notes, "\n"); !strings.Contains(notes, "TCP firewall rule was not created") {
		t.Errorf("notes = %q", rep.Notes)
	}
}

// TestWindowsFirewallRemove is `tailpaw agent firewall --remove`. A dry run
// prints the plan and asks nothing. Without an administrator the rules are
// left alone, and the report says they are still there when there are.
func TestWindowsFirewallRemove(t *testing.T) {
	removeTitle := "Remove the firewall rules named " + Name
	t.Run("a dry run asks nothing", func(t *testing.T) {
		for _, yes := range []bool{true, false} {
			in, h := newInstaller(t, "windows", Options{Exe: winTestExe, DryRun: true}, WithElevated(elevated(yes)))
			rep, err := in.Firewall(context.Background(), true)
			if err != nil {
				t.Fatalf("Firewall: %v", err)
			}
			want := []Action{{Title: removeTitle + " if present", Command: winNetshDelete}}
			if len(h.runner.calls) != 0 || !reflect.DeepEqual(rep.Actions, want) {
				t.Errorf("elevated %v: asked %q, actions %+v; want nothing asked, and %+v", yes, h.runner.calls, rep.Actions, want)
			}
			if notes := strings.Join(rep.Notes, " "); !strings.Contains(notes, "Removing the firewall rules needs an administrator prompt") {
				t.Errorf("elevated %v: notes = %q", yes, rep.Notes)
			}
		}
	})
	for _, tc := range []struct {
		name    string
		rules   func() string // netsh's answer about the rules; none when nil
		still   bool          // the rules are still there, and it is said
		skipped bool
	}{
		{"without an administrator, rules there", func() string { return zhRules(zhTCP(), zhUDP()) }, true, true},
		{"without an administrator, no rules", nil, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, h := newInstaller(t, "windows", Options{Exe: winTestExe}, WithElevated(elevated(false)))
			if tc.rules != nil {
				h.runner.will(winNetshShow).out = tc.rules()
			}
			rep, err := in.Firewall(context.Background(), true)
			if err != nil || len(rep.Failed()) != 0 {
				t.Fatalf("Firewall = %v with %+v failed", err, rep.Failed())
			}
			// The rules are read, to say whether they are still there,
			// and are not touched.
			if len(rep.Actions) != 1 || rep.Actions[0].Title != removeTitle || rep.Actions[0].Skipped == "" || h.runner.ran("delete rule") {
				t.Errorf("actions = %+v, commands = %q", rep.Actions, h.runner.calls)
			}
			if notes := strings.Join(rep.Notes, " "); strings.Contains(notes, "are still there") != tc.still {
				t.Errorf("notes = %q, want it said that the rules are still there: %v", rep.Notes, tc.still)
			}
		})
	}
	t.Run("with an administrator", func(t *testing.T) {
		in, h := newInstaller(t, "windows", Options{Exe: winTestExe}, WithElevated(elevated(true)))
		rep, err := in.Firewall(context.Background(), true)
		if err != nil || len(rep.Failed()) != 0 || len(rep.Actions) != 1 || rep.Actions[0].Skipped != "" {
			t.Fatalf("Firewall = %v with %+v failed, actions %+v", err, rep.Failed(), rep.Actions)
		}
		if !reflect.DeepEqual(h.runner.calls, []string{winNetshDelete}) || rep.Actions[0].Command != winNetshDelete {
			t.Errorf("commands = %q, action = %+v; want the one netsh delete", h.runner.calls, rep.Actions[0])
		}
	})
}

func TestWindowsFirstInstallHasNoOldRulesToRemove(t *testing.T) {
	in, h := newInstaller(t, "windows", Options{Exe: winTestExe, Mode: ModeService}, WithElevated(elevated(true)))
	h.runner.willErr(winNetshDelete, "No rules match the specified criteria.\r\n")
	rep, err := in.Install(context.Background())
	if err != nil || len(rep.Failed()) != 0 {
		t.Fatalf("Install = %v with %+v failed", err, rep.Failed())
	}
	// The fourth step, after the service's directory, the service and
	// its start.
	if rep.Actions[3].Skipped != "there were none" || rep.Actions[3].Err != "" {
		t.Errorf("delete step = %+v", rep.Actions[3])
	}
}

func TestWindowsUninstallRemovesValueRulesAndService(t *testing.T) {
	in, h := newInstaller(t, "windows", Options{Exe: winTestExe}, WithElevated(elevated(true)))
	h.runKey.values["Tailpaw"] = winRunValue
	h.svc.st = ServiceStatus{Exists: true, Running: true, State: "RUNNING", Command: `"C:\Program Files\Tailpaw\tailpaw.exe" agent run`}
	rep, err := in.Uninstall(context.Background())
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if _, exists := h.runKey.values["Tailpaw"]; exists {
		t.Error("the Run value is still there")
	}
	if got := h.svc.verbs(); !reflect.DeepEqual(got, []string{"stop", "delete"}) {
		t.Errorf("service changes = %v", got)
	}
	if !reflect.DeepEqual(h.runner.calls, []string{winNetshDelete}) {
		t.Errorf("commands = %q", h.runner.calls)
	}
	var titles []string
	for _, a := range rep.Actions {
		titles = append(titles, a.Title)
	}
	want := []string{"Remove the autostart entry (HKCU Run)", "Stop the Tailpaw service", "Delete the Tailpaw service", "Remove the firewall rules named Tailpaw"}
	if !reflect.DeepEqual(titles, want) {
		t.Errorf("titles = %q, want %q", titles, want)
	}
	if len(rep.Failed()) != 0 {
		t.Errorf("failed = %+v", rep.Failed())
	}
}

func TestWindowsUninstallWithoutAnAdministrator(t *testing.T) {
	ctx := context.Background()
	t.Run("leaves the rules with a note", func(t *testing.T) {
		in, h := newInstaller(t, "windows", Options{Exe: winTestExe}, WithElevated(elevated(false)))
		h.runKey.values["Tailpaw"] = winRunValue
		h.runner.will(winNetshShow).out = zhRules(zhRule("Tailpaw", "是", "入", "域,专用", "TCP", "47474-47475", winTestExe, "允许"))
		rep, err := in.Uninstall(ctx)
		if err != nil {
			t.Fatalf("Uninstall: %v", err)
		}
		if _, exists := h.runKey.values["Tailpaw"]; exists || len(h.runner.calls) != 1 {
			t.Fatalf("Run value %q, commands %q", h.runKey.values["Tailpaw"], h.runner.calls)
		}
		last := rep.Actions[len(rep.Actions)-1]
		if last.Skipped == "" || !strings.Contains(strings.Join(rep.Notes, "\n"), "still there") {
			t.Errorf("last action = %+v, notes = %q", last, rep.Notes)
		}
	})
	t.Run("keeps a running service only with an error", func(t *testing.T) {
		in, h := newInstaller(t, "windows", Options{Exe: winTestExe}, WithElevated(elevated(false)))
		h.svc.st = ServiceStatus{Exists: true, Running: true, State: "RUNNING"}
		_, err := in.Uninstall(ctx)
		if !errors.Is(err, ErrNotElevated) || len(h.svc.ops) != 0 {
			t.Fatalf("Uninstall error = %v, service changes = %v", err, h.svc.ops)
		}
	})
}

func TestWindowsInstalled(t *testing.T) {
	ctx := context.Background()
	t.Run("nothing", func(t *testing.T) {
		in, _ := newInstaller(t, "windows", Options{Exe: winTestExe})
		st, err := in.Installed(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if st.Autostart || st.ServiceRunning || st.FirewallRules || st.Exe != "" || st.Mode != ModeUser {
			t.Errorf("Status = %+v", st)
		}
	})
	t.Run("user mode", func(t *testing.T) {
		in, h := newInstaller(t, "windows", Options{Exe: winTestExe}, agentOn(runningAgent()))
		h.runKey.values["Tailpaw"] = winRunValue
		h.runner.will(winNetshShow).out = zhRules(zhRule("Tailpaw", "是", "入", "域,专用", "TCP", "47474-47475", winTestExe, "允许"), zhRule("Tailpaw", "是", "入", "域,专用", "UDP", "47474-47475", winTestExe, "允许"))
		st, err := in.Installed(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Autostart || !st.ServiceRunning || !st.FirewallRules || st.Exe != winTestExe || st.Mode != ModeUser {
			t.Errorf("Status = %+v", st)
		}
	})
	t.Run("service mode", func(t *testing.T) {
		in, h := newInstaller(t, "windows", Options{Exe: winTestExe, Mode: ModeService})
		h.svc.st = ServiceStatus{Exists: true, Running: true, State: "RUNNING", Command: `"C:\Program Files\Tailpaw\tailpaw.exe" agent run`}
		st, err := in.Installed(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode != ModeService || !st.Autostart || !st.ServiceRunning || st.Exe != winTestExe {
			t.Errorf("Status = %+v", st)
		}
	})
}
