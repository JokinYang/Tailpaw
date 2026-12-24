package agentinstall

import (
	"context"
	"errors"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"tailpaw/internal/agent"
)

// The macOS logic, tested on any host: launchd is a fake that keeps track
// of what it was told.

const (
	macTestExe  = "/Applications/Tail & Paw/tailpaw"
	macUserList = "/home/dev/Library/LaunchAgents/com.tailpaw.agent.plist"
	macSysList  = "/Library/LaunchDaemons/com.tailpaw.agent.plist"
	macUserJob  = "gui/501/com.tailpaw.agent"
	macSysJob   = "system/com.tailpaw.agent"
)

// fakeLaunchd answers launchctl by what it has loaded, and everything else
// the way fakeRunner does. It remembers the calls that change something.
type fakeLaunchd struct {
	*fakeRunner
	jobs     map[string]bool // loaded jobs, and whether they run
	disabled map[string]bool
	desktop  bool // the user is signed in to the desktop
	lingers  int  // how often an unloaded job is still seen afterwards
	leaving  map[string]int
	did      []string
}

func (l *fakeLaunchd) Run(ctx context.Context, name string, args ...string) (string, error) {
	fail := func(msg string) (string, error) { return msg, errors.New("exit status 113") }
	if name != "launchctl" {
		if strings.HasPrefix(strings.Join(args, " "), "--add") || strings.HasPrefix(strings.Join(args, " "), "--unblockapp") || strings.HasPrefix(strings.Join(args, " "), "--remove") {
			l.did = append(l.did, CommandLine("socketfilterfw", args...))
		}
		return l.fakeRunner.Run(ctx, name, args...)
	}
	switch args[0] {
	case "print":
		if args[1] == "gui/501" {
			if !l.desktop {
				return fail("Could not find domain for port\n")
			}
			return "gui/501 = {\n", nil
		}
		if l.leaving[args[1]] > 0 {
			l.leaving[args[1]]--
			return args[1] + " = {\n\tstate = SIGTERMed\n}\n", nil
		}
		running, loaded := l.jobs[args[1]]
		if !loaded {
			return fail("Could not find service \"com.tailpaw.agent\" in domain\n")
		}
		if !running {
			return args[1] + " = {\n\tstate = not running\n\tlast exit code = 1\n\tspawn = {\n\t\tstate = running\n\t}\n}\n", nil
		}
		return args[1] + " = {\n\tstate = running\n\tlast exit code = (never exited)\n}\n", nil
	case "print-disabled":
		if l.disabled[args[1]+"/com.tailpaw.agent"] {
			return "\tdisabled services = {\n\t\t\"com.other\" => enabled\n\t\t\"com.tailpaw.agent\" => disabled\n\t}\n", nil
		}
		return "\tdisabled services = {\n\t\t\"com.other\" => disabled\n\t}\n", nil
	}
	l.did = append(l.did, CommandLine(name, args...))
	switch args[0] {
	case "bootstrap":
		job := args[1] + "/com.tailpaw.agent"
		if _, loaded := l.jobs[job]; loaded || l.leaving[job] > 0 {
			return fail("Bootstrap failed: 5: Input/output error\n")
		}
		l.jobs[job] = true
	case "bootout":
		if _, loaded := l.jobs[args[1]]; !loaded {
			return fail("Boot-out failed: 3: No such process\n")
		}
		delete(l.jobs, args[1])
		l.leaving[args[1]] = l.lingers
	case "enable":
		delete(l.disabled, args[1])
	case "kickstart":
		l.jobs[args[1]] = true
	}
	return "", nil
}

func newMac(t *testing.T, opts Options, extra ...InstallerOption) (*Installer, *harness, *fakeLaunchd) {
	t.Helper()
	l := &fakeLaunchd{fakeRunner: newRunner(), jobs: map[string]bool{}, disabled: map[string]bool{}, desktop: true, leaving: map[string]int{}}
	l.will(socketfilterfw + " --getglobalstate").out = "Firewall is disabled. (State = 0)\n"
	if opts.Exe == "" {
		opts.Exe = macTestExe
	}
	root := opts.Mode == ModeService
	all := append([]InstallerOption{WithRunner(l), withUID(501), WithElevated(elevated(root))}, extra...)
	in, h := newInstaller(t, "darwin", opts, all...)
	return in, h, l
}

func mustInstall(t *testing.T, in *Installer) Report {
	t.Helper()
	rep, err := in.Install(context.Background())
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if len(rep.Failed()) != 0 {
		t.Fatalf("failed steps: %+v", rep.Failed())
	}
	return rep
}

func TestDarwinUserInstall(t *testing.T) {
	in, h, l := newMac(t, Options{})
	rep := mustInstall(t, in)
	plist := string(h.fs.files[macUserList])
	for _, want := range []string{
		"<key>ProgramArguments</key>\n\t<array>\n\t\t<string>/Applications/Tail &amp; Paw/tailpaw</string>\n\t\t<string>agent</string>\n\t\t<string>run</string>\n\t</array>",
		"<key>PATH</key>\n\t\t<string>" + testPath + "</string>",
		"<key>RunAtLoad</key>\n\t<true/>",
		"<key>SuccessfulExit</key>\n\t\t<false/>",
		"<key>StandardErrorPath</key>\n\t<string>/home/dev/Library/Logs/tailpaw-agent.log</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("the property list lacks %q:\n%s", want, plist)
		}
	}
	if strings.Contains(plist, "UserName") {
		t.Errorf("a LaunchAgent names an account:\n%s", plist)
	}
	if got := in.session(context.Background()).plistExe(macUserList); got != macTestExe {
		t.Errorf("the program read back = %q", got)
	}
	if want := []string{"launchctl bootstrap gui/501 " + macUserList}; !reflect.DeepEqual(l.did, want) {
		t.Errorf("did %q, want %q", l.did, want)
	}
	if !rep.Started {
		t.Error("the report does not say launchd starts the agent")
	}

	// The same again leaves a running agent alone: somebody may be
	// connected through it.
	l.did = nil
	mustInstall(t, in)
	if want := []string{"launchctl kickstart " + macUserJob}; !reflect.DeepEqual(l.did, want) {
		t.Errorf("installing again did %q, want %q", l.did, want)
	}

	// Something else to start has launchd take the job in anew, once it
	// has let go of the old one.
	l.did, l.lingers = nil, 2
	h.fs.files[macUserList] = []byte("an older one")
	mustInstall(t, in)
	if want := []string{"launchctl bootout " + macUserJob, "launchctl bootstrap gui/501 " + macUserList}; !reflect.DeepEqual(l.did, want) {
		t.Errorf("a changed install did %q, want %q", l.did, want)
	}
}

func TestDarwinPlistIsOne(t *testing.T) {
	plutil, err := exec.LookPath("plutil")
	if err != nil {
		t.Skip("no plutil on this machine")
	}
	for _, mode := range []Mode{ModeUser, ModeService} {
		cmd := exec.Command(plutil, "-lint", "-")
		cmd.Stdin = strings.NewReader(darwinPlist(Options{Exe: macTestExe, Mode: mode, ServiceUser: "dev"}, testPath, "/tmp/a<b>.log"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v: %s", mode, err, out)
		}
	}
}

func TestDarwinServiceInstall(t *testing.T) {
	in, h, l := newMac(t, Options{Mode: ModeService, ServiceUser: "_tailpaw"})
	rep := mustInstall(t, in)
	plist := string(h.fs.files[macSysList])
	for _, want := range []string{
		"<string>--data-dir</string>\n\t\t<string>/var/db/tailpaw</string>",
		"<key>UserName</key>\n\t<string>_tailpaw</string>",
		"<string>/var/db/tailpaw/agent.log</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("the property list lacks %q:\n%s", want, plist)
		}
	}
	if !reflect.DeepEqual(h.madeDirs, []string{"/var/db/tailpaw"}) {
		t.Errorf("made %q for the data", h.madeDirs)
	}
	if want := []string{"launchctl bootstrap system " + macSysList}; !reflect.DeepEqual(l.did, want) {
		t.Errorf("did %q, want %q", l.did, want)
	}
	if notes := strings.Join(rep.Notes, " "); !strings.Contains(notes, "sudo tailpaw agent pair --data-dir /var/db/tailpaw") || strings.Contains(notes, "systemctl") {
		t.Errorf("notes = %q", rep.Notes)
	}
}

func TestDarwinInstallNeedsTheRightAccount(t *testing.T) {
	in, h, l := newMac(t, Options{Mode: ModeService}, WithElevated(elevated(false)))
	if _, err := in.Install(context.Background()); !errors.Is(err, ErrNotElevated) {
		t.Errorf("a service without root: %v", err)
	}
	user, h2, l2 := newMac(t, Options{}, WithElevated(elevated(true)))
	if _, err := user.Install(context.Background()); err == nil || !strings.Contains(err.Error(), "without sudo") {
		t.Errorf("a LaunchAgent as root: %v", err)
	}
	if len(h.fs.files)+len(h2.fs.files)+len(h.madeDirs)+len(l.did)+len(l2.did) != 0 {
		t.Error("something was done all the same")
	}
}

func TestDarwinInstallWhenLaunchdCannotStartIt(t *testing.T) {
	// Over SSH, with nobody at the desktop: in place for the next login.
	in, h, l := newMac(t, Options{})
	l.desktop = false
	rep := mustInstall(t, in)
	if len(l.did) != 0 || rep.Started || h.fs.files[macUserList] == nil || !strings.Contains(strings.Join(rep.Notes, " "), "next signs in") {
		t.Errorf("without a desktop session: did %q, %+v", l.did, rep)
	}
	// With an agent started by hand in the way.
	in, _, l = newMac(t, Options{}, agentOn(agent.ControlStatus{Name: "bench"}))
	rep = mustInstall(t, in)
	if len(l.did) != 0 || rep.Started || !strings.Contains(strings.Join(rep.Notes, " "), "started by hand") {
		t.Errorf("with an agent running: did %q, %+v", l.did, rep)
	}
	// After it was turned off in the settings.
	in, _, l = newMac(t, Options{})
	l.disabled[macUserJob] = true
	mustInstall(t, in)
	if len(l.did) != 2 || l.did[0] != "launchctl enable "+macUserJob {
		t.Errorf("disabled: did %q", l.did)
	}
}

func TestDarwinDryRunDoesNothing(t *testing.T) {
	for _, mode := range []Mode{ModeUser, ModeService} {
		in, h, l := newMac(t, Options{Mode: mode, DryRun: true}, WithElevated(elevated(false)))
		h.fs.files[macSysList] = []byte("x")
		rep := mustInstall(t, in)
		un, err := in.Uninstall(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		in.Firewall(context.Background(), false) //nolint:errcheck // judged by what was done
		if len(rep.Actions) == 0 || len(un.Actions) == 0 {
			t.Errorf("%s: an empty plan", mode)
		}
		if len(l.did) != 0 || len(h.fs.files) != 1 || len(h.madeDirs) != 0 {
			t.Errorf("%s: did %q, made %q, files %d", mode, l.did, h.madeDirs, len(h.fs.files))
		}
	}
}

func TestDarwinUninstall(t *testing.T) {
	ctx := context.Background()
	in, h, l := newMac(t, Options{})
	mustInstall(t, in)
	l.did = nil
	if _, err := in.Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	if len(h.fs.files) != 0 || len(l.jobs) != 0 {
		t.Errorf("left behind: %v, %v", h.fs.files, l.jobs)
	}
	// Nothing there is nothing to do, and no failure.
	if rep, err := in.Uninstall(ctx); err != nil || len(rep.Failed()) != 0 {
		t.Errorf("again: %v, %+v", err, rep.Failed())
	}
	// The system's is root's to remove, and says so.
	h.fs.files[macSysList], l.jobs[macSysJob] = []byte("x"), true
	if _, err := in.Uninstall(ctx); !errors.Is(err, ErrNotElevated) || !strings.Contains(err.Error(), "sudo tailpaw agent uninstall") {
		t.Errorf("a service, without root: %v", err)
	}
	root, h, l := newMac(t, Options{}, WithElevated(elevated(true)))
	h.fs.files[macSysList], h.fs.files[macUserList], l.jobs[macSysJob] = []byte("x"), []byte("x"), true
	rep, err := root.Uninstall(ctx)
	if err != nil || h.fs.files[macSysList] != nil || h.fs.files[macUserList] == nil || len(l.jobs) != 0 {
		t.Errorf("as root: %v, files %v, jobs %v", err, h.fs.files, l.jobs)
	}
	if !strings.Contains(strings.Join(rep.Notes, " "), "without sudo") {
		t.Errorf("the user's LaunchAgent goes unmentioned: %q", rep.Notes)
	}
}

func TestDarwinInstalled(t *testing.T) {
	in, _, l := newMac(t, Options{})
	st, err := in.Installed(context.Background())
	if err != nil || st.Autostart || st.ServiceRunning || st.Exe != "" || !st.FirewallRules {
		t.Errorf("nothing there: %+v, %v", st, err)
	}
	mustInstall(t, in)
	if st, _ = in.Installed(context.Background()); !st.Autostart || !st.ServiceRunning || st.Exe != macTestExe || st.Mode != ModeUser {
		t.Errorf("installed: %+v", st)
	}
	l.jobs[macUserJob] = false
	l.disabled[macUserJob] = true
	if st, _ = in.Installed(context.Background()); st.Autostart || st.ServiceRunning {
		t.Errorf("disabled and stopped: %+v", st)
	}
}

func TestDarwinFirewall(t *testing.T) {
	ask := socketfilterfw + " "
	for _, tc := range []struct {
		name, state, all, app string
		severity, title       string
		inTheWay              bool
	}{
		{"off", "Firewall is disabled. (State = 0)", "", "", SeverityOK, "firewall is off", false},
		{"allowed", "Firewall is enabled. (State = 1)", "Firewall has block all state set to disabled.", "Incoming connection to %s is permitted.", SeverityOK, "lets tailpaw in", false},
		{"blocked", "Firewall is enabled. (State = 1)", "Firewall has block all state set to disabled.", "Incoming connection to %s is blocked.", SeverityError, "blocks tailpaw", true},
		{"no entry", "Firewall is enabled. (State = 1)", "Firewall has block all state set to disabled.", "The application is not part of the firewall", SeverityWarn, "may keep the LAN out", true},
		{"block all", "Firewall is enabled. (State = 1)", "Firewall has block all state set to enabled.", "Incoming connection to %s is permitted.", SeverityError, "blocks all", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exe := "/opt/blocked/permitted/tailpaw" // a path is not an answer
			in, _, l := newMac(t, Options{Exe: exe}, WithElevated(elevated(false)))
			l.will(ask + "--getglobalstate").out = tc.state
			l.will(ask + "--getblockall").out = tc.all
			l.will(ask + "--getappblocked " + exe).out = strings.ReplaceAll(tc.app, "%s", exe)
			s := in.session(context.Background())
			if f := s.darwinFirewallFinding(); f.Severity != tc.severity || !strings.Contains(f.Title, tc.title) {
				t.Errorf("finding = %+v", f)
			}
			if got := s.darwinFirewall().inTheWay(); got != tc.inTheWay {
				t.Errorf("inTheWay = %v", got)
			}
			// Without root an install only says what to do.
			rep := mustInstall(t, in)
			if got := strings.Contains(strings.Join(rep.Notes, " "), "--unblockapp"); got != tc.inTheWay || len(l.did) != 1 {
				t.Errorf("did %q, notes %q", l.did, rep.Notes)
			}
		})
	}
	root, _, l := newMac(t, Options{Exe: "/opt/tailpaw"}, WithElevated(elevated(true)))
	for _, remove := range []bool{false, true} {
		if _, err := root.Firewall(context.Background(), remove); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"socketfilterfw --add /opt/tailpaw", "socketfilterfw --unblockapp /opt/tailpaw", "socketfilterfw --remove /opt/tailpaw"}; !reflect.DeepEqual(l.did, want) {
		t.Errorf("did %q, want %q", l.did, want)
	}
}

func TestDarwinDoctor(t *testing.T) {
	ctx := context.Background()
	doctor := func(in *Installer) []Finding {
		t.Helper()
		f, err := in.session(ctx).doctor()
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range f {
			if strings.Contains(x.Detail+x.Fix, "systemctl") {
				t.Errorf("a Mac is told about systemd: %+v", x)
			}
		}
		return f
	}
	in, h, l := newMac(t, Options{}, WithElevated(elevated(false)))
	if f := doctor(in); !hasFinding(f, SeverityError, "does not start by itself") || !hasFinding(f, SeverityError, "not running") {
		t.Errorf("nothing installed: %+v", f)
	}
	mustInstall(t, in)
	if f := doctor(in); !hasFinding(f, SeverityOK, "starts at every login") || !hasFinding(f, SeverityWarn, "does not answer") {
		t.Errorf("running, but silent: %+v", f)
	}
	l.jobs[macUserJob] = false
	f := finding(doctor(in), "not running")
	if f == nil || !strings.Contains(f.Detail, "last exit code 1") || !strings.Contains(f.Detail, "tailpaw-agent.log") || f.Fix != "Start it: launchctl kickstart "+macUserJob {
		t.Errorf("stopped: %+v", f)
	}
	l.disabled[macUserJob] = true
	h.fs.files[macSysList] = []byte("x")
	if f := doctor(in); !hasFinding(f, SeverityError, "told not to start") || !hasFinding(f, SeverityWarn, "Both a LaunchAgent") {
		t.Errorf("disabled, and there twice: %+v", f)
	}
	up, _, _ := newMac(t, Options{}, agentOn(agent.ControlStatus{Name: "bench", SSHAddr: "0.0.0.0:47474"}))
	if f := doctor(up); !hasFinding(f, SeverityOK, "The agent is running") {
		t.Errorf("answering: %+v", f)
	}
}

func TestParseBSDNetstat(t *testing.T) {
	got := parseBSDNetstat(`Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  127.0.0.1.5173         *.*                    LISTEN
tcp46      0      0  *.47474                *.*                    LISTEN
tcp4       0      0  192.168.1.5.47475      *.*                    LISTEN
tcp6       0      0  ::1.8080               *.*                    LISTEN
tcp4       0      0  192.168.1.5.62100      198.18.0.24.443        ESTABLISHED
udp46      0      0  *.47476                *.*
udp4       0      0  198.18.0.1.54924       198.18.0.4.443
udp4       0      0  *.*                    *.*
`)
	if want := map[int]bool{47474: true, 47475: true, 47476: true}; !reflect.DeepEqual(got, want) {
		t.Errorf("ports = %v, want %v", got, want)
	}
}
