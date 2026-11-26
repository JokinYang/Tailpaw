package agentinstall

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// The Linux logic, tested on any host: every step ends in a fake.

const (
	userUnit = "[Unit]\nDescription=Tailpaw Agent\nAfter=network-online.target\nWants=network-online.target\n\n" +
		"[Service]\nExecStart=/opt/tailpaw/tailpaw agent run\nRestart=on-failure\nRestartSec=3\n" +
		"Environment=PATH=" + testPath + "\n\n[Install]\nWantedBy=default.target\n"
	userUnitPath   = "/home/dev/.config/systemd/user/tailpaw.service"
	systemUnitPath = "/etc/systemd/system/tailpaw.service"
	linLinger      = "loginctl show-user dev -p Linger"
)

func commands(rep Report) []string {
	var out []string
	for _, a := range rep.Actions {
		out = append(out, a.Command)
	}
	return out
}

func TestLinuxUnitFileUserMode(t *testing.T) {
	in, h := newInstaller(t, "linux", Options{Exe: linTestExe})
	h.runner.will(linLinger).out = "Linger=yes\n"
	rep, err := in.Install(context.Background())
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if got := string(h.fs.files[userUnitPath]); got != userUnit {
		t.Fatalf("unit =\n%s\nwant\n%s", got, userUnit)
	}
	if !reflect.DeepEqual(h.fs.dirs, []string{"/home/dev/.config/systemd/user"}) {
		t.Errorf("directories made = %q", h.fs.dirs)
	}
	want := []string{
		"cat > '/home/dev/.config/systemd/user/tailpaw.service' <<'EOF'\n" + userUnit + "EOF",
		"systemctl --user daemon-reload",
		"systemctl --user enable --now tailpaw",
	}
	if got := commands(rep); !reflect.DeepEqual(got, want) {
		t.Errorf("commands = %q, want %q", got, want)
	}
	if len(rep.Failed()) != 0 || len(rep.Notes) != 0 {
		t.Errorf("failed = %+v, notes = %q", rep.Failed(), rep.Notes)
	}
}

func TestLinuxUnitFileSystemMode(t *testing.T) {
	in, h := newInstaller(t, "linux", Options{Exe: linTestExe, Mode: ModeService, ServiceUser: "tailpaw"}, WithElevated(elevated(true)))
	rep, err := in.Install(context.Background())
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	want := "[Unit]\nDescription=Tailpaw Agent\nAfter=network-online.target\nWants=network-online.target\n\n" +
		"[Service]\nExecStart=/opt/tailpaw/tailpaw agent run --data-dir /var/lib/tailpaw\n" +
		"StateDirectory=tailpaw\nStateDirectoryMode=0700\n" +
		"User=tailpaw\nRestart=on-failure\nRestartSec=3\n" +
		"Environment=PATH=" + testPath + "\n\n[Install]\nWantedBy=multi-user.target\n"
	if got := string(h.fs.files[systemUnitPath]); got != want {
		t.Fatalf("unit =\n%s\nwant\n%s", got, want)
	}
	if _, ok := h.fs.files[userUnitPath]; ok {
		t.Error("service mode wrote a user unit")
	}
	wantCommands := []string{"systemctl daemon-reload", "systemctl enable --now tailpaw"}
	if got := commands(rep)[1:]; !reflect.DeepEqual(got, wantCommands) {
		t.Errorf("commands = %q, want %q", got, wantCommands)
	}
	if h.runner.ran("loginctl") {
		t.Error("service mode asked about lingering")
	}
	// Where the data is and how to reach the agent there; and where what
	// the agent reports can be read, which on Linux is the journal and not
	// a file in the directory, as it is on Windows.
	notes := strings.Join(rep.Notes, " ")
	for _, want := range []string{"keeps its data in /var/lib/tailpaw", "sudo tailpaw agent pair --data-dir /var/lib/tailpaw", "sudo journalctl -u tailpaw"} {
		if !strings.Contains(notes, want) {
			t.Errorf("the notes do not say %q: %q", want, rep.Notes)
		}
	}
	if strings.Contains(notes, "agent.log") {
		t.Errorf("on Linux no agent writes agent.log, and the notes send people to it: %q", rep.Notes)
	}
}

// TestLinuxServiceUnitNamesItsDataDirectory: a system service has no HOME,
// and the agent finds its default data directory through one. Told nothing,
// the agent started by the system's unit would have nowhere to keep its
// identity, and would not start: the unit names the directory. The default
// is one systemd makes for the service's own account; one that was given is
// the administrator's to have made.
func TestLinuxServiceUnitNamesItsDataDirectory(t *testing.T) {
	for _, tc := range []struct {
		name     string
		opts     Options
		wantExec string
		stateDir bool // systemd is asked to make the directory
	}{
		{"as root, told nothing", Options{Mode: ModeService},
			"ExecStart=/opt/tailpaw/tailpaw agent run --data-dir /var/lib/tailpaw", true},
		{"as another account, told nothing", Options{Mode: ModeService, ServiceUser: "dev"},
			"ExecStart=/opt/tailpaw/tailpaw agent run --data-dir /var/lib/tailpaw", true},
		{"a directory that was given", Options{Mode: ModeService, DataDir: "/srv/tailpaw"},
			"ExecStart=/opt/tailpaw/tailpaw agent run --data-dir /srv/tailpaw", false},
		{"the default spelled out", Options{Mode: ModeService, DataDir: "/var/lib/tailpaw"},
			"ExecStart=/opt/tailpaw/tailpaw agent run --data-dir /var/lib/tailpaw", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := tc.opts
			opts.Exe = linTestExe
			in, h := newInstaller(t, "linux", opts, WithElevated(elevated(true)))
			rep, err := in.Install(context.Background())
			if err != nil {
				t.Fatalf("Install: %v", err)
			}
			unit := string(h.fs.files[systemUnitPath])
			if !strings.Contains(unit, tc.wantExec+"\n") {
				t.Errorf("the unit does not start the agent on its data directory:\n%s\nwant %s", unit, tc.wantExec)
			}
			if got := strings.Contains(unit, "StateDirectory=tailpaw\nStateDirectoryMode=0700\n"); got != tc.stateDir {
				t.Errorf("asked systemd for the directory: %v, want %v:\n%s", got, tc.stateDir, unit)
			}
			// Doctor and the control commands look where the service keeps its data.
			if in.dataDir() != tc.opts.serviceDataDir("linux") {
				t.Errorf("dataDir() = %q", in.dataDir())
			}
			if notes := strings.Join(rep.Notes, " "); !strings.Contains(notes, "keeps its data in "+tc.opts.serviceDataDir("linux")) {
				t.Errorf("notes = %q", rep.Notes)
			}
		})
	}
	// A user unit is where the user's own data is, as before.
	in, h := newInstaller(t, "linux", Options{Exe: linTestExe})
	if _, err := in.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if unit := string(h.fs.files[userUnitPath]); !strings.Contains(unit, "ExecStart=/opt/tailpaw/tailpaw agent run\n") || strings.Contains(unit, "StateDirectory") {
		t.Errorf("the user unit =\n%s", unit)
	}
}

func TestLinuxUnitQuotesWhatSystemdWouldMisread(t *testing.T) {
	path := "/opt/Tailpaw Agent/bin:/usr/bin:%USERPROFILE%"
	in, h := newInstaller(t, "linux", Options{Exe: "/opt/Tailpaw Agent/tailpaw"},
		withEnv(func(string) string { return path }))
	unit := linuxUnit(in.opts, path)
	for _, want := range []string{`ExecStart="/opt/Tailpaw Agent/tailpaw" agent run`, `Environment="PATH=/opt/Tailpaw Agent/bin:/usr/bin:%%USERPROFILE%%"`} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	if _, err := in.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := string(h.fs.files[userUnitPath]); got != unit {
		t.Errorf("written unit differs:\n%s", got)
	}
}

func TestLinuxUserModeInstallMentionsLinger(t *testing.T) {
	ctx := context.Background()
	in, h := newInstaller(t, "linux", Options{Exe: linTestExe})
	h.runner.will(linLinger).out = "Linger=no\n"
	rep, err := in.Install(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !h.runner.ran(linLinger) || len(rep.Actions) != 3 {
		t.Fatalf("the linger question became a step: %+v", rep.Actions)
	}
	notes := strings.Join(rep.Notes, "\n")
	if !strings.Contains(notes, "stops when dev logs out") || !strings.Contains(notes, "sudo loginctl enable-linger dev") {
		t.Errorf("notes = %q", rep.Notes)
	}
}

func TestLinuxInstallReportsWhatSystemdSaid(t *testing.T) {
	in, h := newInstaller(t, "linux", Options{Exe: linTestExe})
	h.runner.willErr("systemctl --user enable --now tailpaw", "Failed to connect to bus: No medium found\n")
	_, err := in.Install(context.Background())
	if err == nil || !strings.Contains(err.Error(), "systemctl --user enable --now tailpaw") || !strings.Contains(err.Error(), "No medium found") {
		t.Fatalf("Install error = %v, want the command and systemd's words", err)
	}
	// A missing user bus is a situation a person can fix, so the error
	// says which.
	if !strings.Contains(err.Error(), "no user bus") {
		t.Errorf("Install error does not explain the missing bus: %v", err)
	}
	if h.runner.ran("loginctl") {
		t.Error("the install went on after systemd refused")
	}
}

func TestFirstLineDropsTerminalColors(t *testing.T) {
	got := firstLine("\x1b[0;1;31mSystem has not been booted with systemd as init system (PID 1). Can't operate.\x1b[0m\r\nsecond line")
	if want := "System has not been booted with systemd as init system (PID 1). Can't operate."; got != want {
		t.Errorf("firstLine = %q, want %q", got, want)
	}
	if got := firstLine("  plain  \n"); got != "plain" {
		t.Errorf("firstLine = %q", got)
	}
}

func TestLinuxServiceModeNeedsRoot(t *testing.T) {
	in, h := newInstaller(t, "linux", Options{Exe: linTestExe, Mode: ModeService}, WithElevated(elevated(false)))
	_, err := in.Install(context.Background())
	if !errors.Is(err, ErrNotElevated) || !strings.Contains(err.Error(), "sudo") {
		t.Fatalf("Install error = %v, want ErrNotElevated and sudo", err)
	}
	if len(h.runner.calls) != 0 || len(h.fs.files) != 0 {
		t.Fatalf("something was done: %q, %v", h.runner.calls, h.fs.files)
	}
}

func TestLinuxUserModeRefusesRoot(t *testing.T) {
	in, h := newInstaller(t, "linux", Options{Exe: linTestExe}, WithElevated(elevated(true)))
	_, err := in.Install(context.Background())
	if err == nil || !strings.Contains(err.Error(), "root") || !strings.Contains(err.Error(), "service mode") {
		t.Fatalf("Install error = %v, want one that tells root to use service mode", err)
	}
	if len(h.runner.calls) != 0 || len(h.fs.files) != 0 {
		t.Fatalf("something was done: %q, %v", h.runner.calls, h.fs.files)
	}
}

func TestLinuxUninstall(t *testing.T) {
	in, h := newInstaller(t, "linux", Options{Exe: linTestExe})
	h.fs.files[userUnitPath] = []byte(userUnit)
	h.fs.files["/home/dev/.config/systemd/user/default.target.wants/tailpaw.service"] = []byte("link")
	rep, err := in.Uninstall(context.Background())
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	want := []string{
		"systemctl --user disable --now tailpaw",
		"rm '/home/dev/.config/systemd/user/tailpaw.service' '/home/dev/.config/systemd/user/default.target.wants/tailpaw.service'",
		"systemctl --user daemon-reload",
	}
	if got := commands(rep); !reflect.DeepEqual(got, want) {
		t.Errorf("commands = %q, want %q", got, want)
	}
	if len(h.fs.files) != 0 {
		t.Errorf("left behind: %v", h.fs.files)
	}
	// The one note is that the agent's data stays.
	if len(rep.Failed()) != 0 || len(rep.Notes) != 1 || !strings.Contains(rep.Notes[0], "data") {
		t.Errorf("failed = %+v, notes = %q", rep.Failed(), rep.Notes)
	}
}

func TestLinuxUninstallSurvivesAnUnreachableManager(t *testing.T) {
	in, h := newInstaller(t, "linux", Options{Exe: linTestExe, Mode: ModeService}, WithElevated(elevated(true)))
	h.fs.files[systemUnitPath] = []byte(userUnit)
	h.runner.willErr("systemctl disable --now tailpaw", "Failed to connect to bus: No medium found\n")
	h.runner.willErr("systemctl daemon-reload", "Failed to connect to bus: No medium found\n")
	rep, err := in.Uninstall(context.Background())
	if err != nil || len(h.fs.files) != 0 {
		t.Fatalf("Uninstall = %v with %v left", err, h.fs.files)
	}
	if len(rep.Failed()) != 0 || len(rep.Notes) != 2 || len(rep.Actions) != 3 || rep.Actions[2].Skipped == "" {
		t.Errorf("failed = %+v, notes = %q, actions = %+v", rep.Failed(), rep.Notes, rep.Actions)
	}
}

func TestLinuxInstalled(t *testing.T) {
	ctx := context.Background()
	t.Run("nothing", func(t *testing.T) {
		in, h := newInstaller(t, "linux", Options{Exe: linTestExe})
		h.runner.willErr("systemctl --user is-enabled tailpaw", "Unit tailpaw.service could not be found.\n")
		h.runner.willErr("systemctl is-enabled tailpaw", "Unit tailpaw.service could not be found.\n")
		st, err := in.Installed(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if st.Autostart || st.ServiceRunning || !st.FirewallRules || st.Exe != "" || st.Mode != ModeUser {
			t.Errorf("Status = %+v", st)
		}
	})
	t.Run("user unit enabled and active", func(t *testing.T) {
		in, h := newInstaller(t, "linux", Options{Exe: linTestExe})
		h.fs.files[userUnitPath] = []byte(userUnit)
		h.runner.will("systemctl --user is-enabled tailpaw").out = "enabled\n"
		h.runner.will("systemctl --user is-active tailpaw").out = "active\n"
		st, err := in.Installed(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Autostart || !st.ServiceRunning || st.Exe != linTestExe || st.Mode != ModeUser {
			t.Errorf("Status = %+v", st)
		}
	})
	t.Run("system unit", func(t *testing.T) {
		in, h := newInstaller(t, "linux", Options{Exe: linTestExe, Mode: ModeService})
		h.fs.files[systemUnitPath] = []byte(userUnit)
		h.runner.willErr("systemctl --user is-enabled tailpaw", "Unit tailpaw.service could not be found.\n")
		h.runner.will("systemctl is-enabled tailpaw").out = "enabled\n"
		h.runner.will("systemctl is-active tailpaw").out = "active\n"
		st, err := in.Installed(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Autostart || !st.ServiceRunning || st.Mode != ModeService {
			t.Errorf("Status = %+v", st)
		}
	})
}
