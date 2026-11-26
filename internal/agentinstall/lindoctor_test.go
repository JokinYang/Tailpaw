package agentinstall

import (
	"context"
	"errors"
	"io/fs"
	"reflect"
	"strings"
	"testing"
)

const (
	ssTCP = `State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
LISTEN 0      4096         0.0.0.0:47474      0.0.0.0:*     users:(("tailpaw",pid=832,fd=3))
LISTEN 0      128            [::]:47475           [::]:*     users:(("tailpaw",pid=832,fd=5))
LISTEN 0      128            127.0.0.1:5432       0.0.0.0:*     users:(("postgres",pid=77,fd=5))
`
	ssUDP = `State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
UNCONN 0      0              0.0.0.0:47474      0.0.0.0:*
UNCONN 0      0              0.0.0.0:47475      0.0.0.0:*
`
	notFoundFirewalld = `exec: "firewall-cmd": executable file not found in $PATH`
	notFoundUfw       = `exec: "ufw": executable file not found in $PATH`
)

// TestDoctorLinux feeds every check what a machine in that state prints.
func TestDoctorLinux(t *testing.T) {
	allGood := []wantFinding{
		{SeverityOK, "Tailpaw starts at every login", "enabled", ""},
		{SeverityOK, "The agent is running", "192.168.1.5", ""},
		{SeverityOK, "keeps running after logout", "Lingering is on for dev", ""},
		{SeverityOK, "No firewall manager is in the way", "", ""},
	}
	cases := []struct {
		name    string
		opts    func(Options) Options
		extra   []InstallerOption
		setup   func(h *harness)
		want    []wantFinding
		notWant []string
	}{
		{name: "healthy", extra: []InstallerOption{agentOn(runningAgent())}, want: allGood},
		{
			name:  "disabled unit",
			setup: func(h *harness) { h.runner.willErr("systemctl --user is-enabled tailpaw", "disabled\n") },
			want:  []wantFinding{{SeverityError, "does not start by itself", "The unit is disabled", "tailpaw agent install"}},
		},
		{
			name: "no unit",
			setup: func(h *harness) {
				h.runner.willErr("systemctl --user is-enabled tailpaw", "Unit tailpaw.service could not be found.\n")
			},
			want: []wantFinding{{SeverityError, "There is no tailpaw unit", "", "tailpaw agent install"}},
		},
		{
			name:  "newer systemd says not-found",
			setup: func(h *harness) { h.runner.willErr("systemctl --user is-enabled tailpaw", "not-found\n") },
			want:  []wantFinding{{SeverityError, "There is no tailpaw unit", "", ""}},
		},
		{
			name:  "masked unit",
			setup: func(h *harness) { h.runner.willErr("systemctl --user is-enabled tailpaw", "masked\n") },
			want:  []wantFinding{{SeverityError, "The unit is masked", "", ""}},
		},
		{
			name: "no user bus",
			setup: func(h *harness) {
				h.runner.willErr("systemctl --user is-enabled tailpaw", "Failed to connect to bus: No medium found\n")
			},
			want:    []wantFinding{{SeverityError, "Cannot reach systemd's user manager", "No medium found", "own session"}},
			notWant: []string{"does not start by itself"},
		},
		{
			name: "no systemd at all",
			setup: func(h *harness) {
				h.runner.willErr("systemctl --user is-enabled tailpaw", "System has not been booted with systemd as init system (PID 1). Can't operate.\n")
			},
			want: []wantFinding{{SeverityError, "does not run systemd", "", ""}},
		},
		{
			name:  "no lingering",
			setup: func(h *harness) { h.runner.will(linLinger).out = "Linger=no\n" },
			want:  []wantFinding{{SeverityWarn, "stops when you log out", "Lingering is off for dev", "sudo loginctl enable-linger dev"}},
		},
		{
			name:  "loginctl cannot say",
			setup: func(h *harness) { h.runner.willErr(linLinger, "User dev not found.\n") },
			want:  []wantFinding{{SeverityWarn, "Could not tell whether the agent survives logout", "User dev not found", "enable-linger"}},
		},
		{
			name: "ufw is active",
			setup: func(h *harness) {
				h.runner.reps["firewall-cmd --state"].err = errors.New(notFoundFirewalld)
				h.runner.will("ufw status").out = "Status: active\n\nTo                         Action      From\n--                         ------      ----\n"
			},
			want:    []wantFinding{{SeverityWarn, "may keep the LAN out (ufw)", "ufw is running", "sudo ufw allow 47474:47475/tcp && sudo ufw allow 47474:47475/udp"}},
			notWant: []string{"No firewall manager"},
		},
		{
			name: "ufw is inactive",
			setup: func(h *harness) {
				h.runner.reps["firewall-cmd --state"].err = errors.New(notFoundFirewalld)
				h.runner.will("ufw status").out = "Status: inactive\n"
			},
			want: []wantFinding{{SeverityOK, "No firewall manager is in the way", "", ""}},
		},
		{
			name: "ufw only answers root",
			setup: func(h *harness) {
				h.runner.reps["firewall-cmd --state"].err = errors.New(notFoundFirewalld)
				h.runner.willErr("ufw status", "ERROR: You need to be root to run this script\n")
			},
			want: []wantFinding{{SeverityWarn, "Could not tell whether a firewall is in the way", "root", "sudo ufw status"}},
		},
		{
			name:  "firewalld is running",
			setup: func(h *harness) { h.runner.will("firewall-cmd --state").out = "running\n" },
			want:  []wantFinding{{SeverityWarn, "may keep the LAN out (firewalld)", "firewalld is running", "firewall-cmd --permanent --add-port=47474-47475/tcp"}},
		},
		{
			name:  "firewalld is installed and stopped",
			setup: func(h *harness) { h.runner.willErr("firewall-cmd --state", "FirewallD is not running\n") },
			want:  []wantFinding{{SeverityOK, "No firewall manager is in the way", "", ""}},
		},
		{
			name: "unit active but nobody answers",
			want: []wantFinding{
				{SeverityWarn, "The unit is active, but the agent does not answer", "control channel", "--data-dir"},
			},
			notWant: []string{"is not running"},
		},
		{
			name: "unit inactive",
			setup: func(h *harness) {
				h.runner.willErr("systemctl --user is-active tailpaw", "inactive\n")
				h.runner.will("ss -ltn").out = ""
				h.runner.will("ss -lun").out = ""
			},
			want:    []wantFinding{{SeverityError, "The agent is not running", "systemd reports the unit inactive", "Start it: systemctl --user start tailpaw"}},
			notWant: []string{"Not every port"},
		},
		{
			// Nothing running is one fact: that its ports are not bound is
			// not another finding. And a unit that is not enabled is not
			// one to tell someone to start and be done.
			name: "unit inactive, and disabled",
			setup: func(h *harness) {
				h.runner.willErr("systemctl --user is-enabled tailpaw", "disabled\n")
				h.runner.willErr("systemctl --user is-active tailpaw", "inactive\n")
				h.runner.will("ss -ltn").out = ""
				h.runner.will("ss -lun").out = ""
			},
			want:    []wantFinding{{SeverityError, "The agent is not running", "systemd reports the unit inactive", "Start it now: \"/opt/tailpaw/tailpaw\" agent run. To have it start at login: tailpaw agent install"}},
			notWant: []string{"Not every port", "Start it: systemctl"},
		},
		{
			name: "unit failed",
			setup: func(h *harness) {
				h.runner.willErr("systemctl --user is-active tailpaw", "failed\n")
				h.runner.will("ss -ltn").out = ""
				h.runner.will("ss -lun").out = ""
			},
			want: []wantFinding{{SeverityError, "The agent is not running", "journalctl --user -u tailpaw", ""}},
		},
		{
			name: "unit state cannot be read for want of a user bus",
			setup: func(h *harness) {
				h.runner.willErr("systemctl --user is-active tailpaw", "Failed to connect to bus: No such file or directory\n")
				h.runner.will("ss -ltn").out = ""
				h.runner.will("ss -lun").out = ""
			},
			want: []wantFinding{
				{SeverityError, "Cannot reach systemd's user manager", "No such file or directory", "own session"},
			},
			notWant: []string{"systemd reports the unit"},
		},
		{
			name: "something else has the port",
			setup: func(h *harness) {
				h.runner.willErr("systemctl --user is-active tailpaw", "inactive\n")
			},
			want:    []wantFinding{{SeverityWarn, "does not answer", "", ""}},
			notWant: []string{"The agent is not running"},
		},
		{
			name: "unit starts another copy",
			setup: func(h *harness) {
				h.fs.files[userUnitPath] = []byte(strings.ReplaceAll(userUnit, linTestExe, "/opt/old/tailpaw"))
			},
			want: []wantFinding{{SeverityWarn, "The unit starts another tailpaw", "/opt/old/tailpaw", "tailpaw agent install"}},
		},
		{
			name: "both managers",
			setup: func(h *harness) {
				h.runner.will("systemctl is-enabled tailpaw").out = "enabled\n"
			},
			want: []wantFinding{{SeverityWarn, "Both a user unit and a system unit are enabled", "", "sudo systemctl disable --now tailpaw"}},
		},
		{
			name:  "service mode, healthy",
			opts:  func(o Options) Options { o.Mode = ModeService; return o },
			extra: []InstallerOption{agentOn(runningAgent())},
			setup: func(h *harness) {
				h.fs.files[systemUnitPath] = []byte(strings.ReplaceAll(userUnit, "default.target", "multi-user.target"))
				h.runner.will("systemctl is-enabled tailpaw").out = "enabled\n"
				h.runner.will("systemctl is-active tailpaw").out = "active\n"
			},
			want: []wantFinding{
				{SeverityOK, "Tailpaw starts at every boot", "/etc/systemd/system/tailpaw.service", ""},
				{SeverityOK, "The agent is running", "", ""},
			},
			notWant: []string{"survives logout", "keeps running after logout", "login"},
		},
		{
			// The unit is up, and its agent answers only those who may
			// read its data directory, /var/lib/tailpaw, which is root's.
			// Said as so, with how to ask again: not as an agent that
			// does not answer.
			name: "service mode, active, but not this account's to ask",
			opts: func(o Options) Options { o.Mode = ModeService; return o },
			setup: func(h *harness) {
				h.runner.will("systemctl is-enabled tailpaw").out = "enabled\n"
				h.runner.will("systemctl is-active tailpaw").out = "active\n"
				h.dialErr = fs.ErrPermission
			},
			want: []wantFinding{
				{SeverityWarn, "not this account's to ask", "/var/lib/tailpaw", "sudo tailpaw agent doctor --mode service"},
				// Where what it reports can be read: the journal here, a
				// file in the directory on Windows.
				{SeverityWarn, "not this account's to ask", "journalctl -u tailpaw", ""},
			},
			notWant: []string{"does not answer"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{Exe: linTestExe}
			if tc.opts != nil {
				opts = tc.opts(opts)
			}
			in, h := newInstaller(t, "linux", opts, tc.extra...)
			h.fs.files[userUnitPath] = []byte(userUnit)
			h.runner.will("systemctl --user is-enabled tailpaw").out = "enabled\n"
			h.runner.will("systemctl --user is-active tailpaw").out = "active\n"
			h.runner.willErr("systemctl is-enabled tailpaw", "Unit tailpaw.service could not be found.\n")
			h.runner.will(linLinger).out = "Linger=yes\n"
			h.runner.reps["firewall-cmd --state"] = &reply{err: errors.New(notFoundFirewalld)}
			h.runner.reps["ufw status"] = &reply{err: errors.New(notFoundUfw)}
			h.runner.will("ss -ltn").out = ssTCP
			h.runner.will("ss -lun").out = ssUDP
			if tc.setup != nil {
				tc.setup(h)
			}
			finds, err := in.session(context.Background()).doctor()
			if err != nil {
				t.Fatalf("doctor: %v", err)
			}
			for _, f := range finds {
				if f.Title == "" || (f.Severity != SeverityOK && f.Severity != SeverityWarn && f.Severity != SeverityError) {
					t.Errorf("%+v is not a finding", f)
				}
			}
			checkFindings(t, finds, tc.want, tc.notWant)
		})
	}
	t.Run("healthy has nothing else to report", func(t *testing.T) {
		in, h := newInstaller(t, "linux", Options{Exe: linTestExe}, agentOn(runningAgent()))
		h.fs.files[userUnitPath] = []byte(userUnit)
		h.runner.will("systemctl --user is-enabled tailpaw").out = "enabled\n"
		h.runner.will("systemctl --user is-active tailpaw").out = "active\n"
		h.runner.willErr("systemctl is-enabled tailpaw", "Unit tailpaw.service could not be found.\n")
		h.runner.will(linLinger).out = "Linger=yes\n"
		h.runner.reps["firewall-cmd --state"] = &reply{err: errors.New(notFoundFirewalld)}
		h.runner.reps["ufw status"] = &reply{err: errors.New(notFoundUfw)}
		h.runner.will("ss -ltn").out = ssTCP
		h.runner.will("ss -lun").out = ssUDP
		finds, err := in.session(context.Background()).doctor()
		if err != nil {
			t.Fatal(err)
		}
		if got := severityCounts(finds); !reflect.DeepEqual(got, map[string]int{SeverityOK: 4}) {
			t.Fatalf("findings = %+v", finds)
		}
	})
}

func TestParseSS(t *testing.T) {
	if got := parseSS(ssTCP); !reflect.DeepEqual(got, map[int]bool{47474: true, 47475: true}) {
		t.Errorf("TCP ports = %v, want 47474 and 47475 without the loopback one", got)
	}
	if got := parseSS(ssUDP); !reflect.DeepEqual(got, map[int]bool{47474: true, 47475: true}) {
		t.Errorf("UDP ports = %v", got)
	}
	if got := parseSS("状态 接收-Q 发送-Q 本地地址:端口 对端地址:端口 进程\n"); len(got) != 0 {
		t.Errorf("a translated heading was read as data: %v", got)
	}
}

func TestUnitNotEnabledWords(t *testing.T) {
	cases := map[string]string{
		"disabled\n":                   "does not start by itself",
		"static\n":                     "does not start by itself",
		"masked\n":                     "The unit is masked",
		"Unit x could not be found.\n": "There is no tailpaw unit",
		"Failed to connect to bus: No medium found\n": "Cannot reach",
	}
	for out, want := range cases {
		if title, detail, _ := unitNotEnabled(out, ModeUser); !strings.Contains(title+" "+detail, want) {
			t.Errorf("unitNotEnabled(%q) = %q, %q; want it to say %q", out, title, detail, want)
		}
	}
	if _, _, fix := unitNotEnabled("masked\n", ModeUser); fix != "systemctl --user unmask tailpaw" {
		t.Errorf("fix for a masked user unit = %q", fix)
	}
}
