package agentinstall

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// The Windows logic, tested on any host: every step ends in a fake.

const (
	winRunValue    = `conhost.exe --headless "C:\Program Files\Tailpaw\tailpaw.exe" agent run`
	winRegAdd      = `reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v Tailpaw /t REG_SZ /d "conhost.exe --headless \"C:\Program Files\Tailpaw\tailpaw.exe\" agent run" /f`
	winRegDelete   = `reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v Tailpaw /f`
	winNetshDelete = `netsh advfirewall firewall delete rule name=Tailpaw`
	winNetshShow   = `netsh advfirewall firewall show rule name=Tailpaw verbose`
	winSCCreate    = `sc.exe create Tailpaw binPath= "\"C:\Program Files\Tailpaw\tailpaw.exe\" agent run" start= delayed-auto DisplayName= "Tailpaw Agent"`
	winSCConfig    = `sc.exe config Tailpaw binPath= "\"C:\Program Files\Tailpaw\tailpaw.exe\" agent run" start= delayed-auto`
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
	if len(h.runner.calls) != 0 {
		t.Errorf("commands run without an administrator: %v", h.runner.calls)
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

func TestWindowsServiceModeSequence(t *testing.T) {
	in, h := newInstaller(t, "windows", Options{Exe: winTestExe, Mode: ModeService}, WithElevated(elevated(true)))
	rep, err := in.Install(context.Background())
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	wantOps := []svcOp{
		{"create", "Tailpaw", winTestExe, []string{"agent", "run"}, ServiceConfig{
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
	wantCommands := []string{winSCCreate, "sc.exe start Tailpaw", winNetshDelete, winNetshAdd("TCP", "private,domain"), winNetshAdd("UDP", "private,domain")}
	if !reflect.DeepEqual(commands, wantCommands) {
		t.Errorf("commands = %q, want %q", commands, wantCommands)
	}
	if len(rep.Failed()) != 0 || len(h.runKey.ops) != 0 {
		t.Errorf("failed = %+v, registry = %v", rep.Failed(), h.runKey.ops)
	}
	if !strings.Contains(strings.Join(rep.Notes, "\n"), "session 0") {
		t.Errorf("nothing about session 0: %q", rep.Notes)
	}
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
	if want := fmt.Sprintf("%q agent run", winTestExe); h.svc.st.Command != want {
		t.Errorf("service command = %q, want %q", h.svc.st.Command, want)
	}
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

func TestWindowsFirstInstallHasNoOldRulesToRemove(t *testing.T) {
	in, h := newInstaller(t, "windows", Options{Exe: winTestExe, Mode: ModeService}, WithElevated(elevated(true)))
	h.runner.willErr(winNetshDelete, "No rules match the specified criteria.\r\n")
	rep, err := in.Install(context.Background())
	if err != nil || len(rep.Failed()) != 0 {
		t.Fatalf("Install = %v with %+v failed", err, rep.Failed())
	}
	if rep.Actions[2].Skipped != "there were none" || rep.Actions[2].Err != "" {
		t.Errorf("delete step = %+v", rep.Actions[2])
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
