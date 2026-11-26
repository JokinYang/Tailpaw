package agentinstall

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

// TestInstallCarriesTheDataDir is an install that was told where the agent
// keeps its data: what starts the agent at sign-in, as a service or under
// systemd has to say so too, or the agent would start on the default data
// directory and find neither its identity nor its clients there. With the
// default directory, nothing extra is said.
func TestInstallCarriesTheDataDir(t *testing.T) {
	dir := `D:\agent data`
	wantArgs := []string{"agent", "run", "--data-dir", dir}
	wantTail := ` agent run --data-dir "` + dir + `"`

	// Windows, in user mode: the Run value.
	in, h := newInstaller(t, "windows", Options{Exe: winTestExe, DataDir: dir}, WithElevated(elevated(false)))
	want := `conhost.exe --headless "` + winTestExe + `"` + wantTail
	if got := in.AutostartCommand(); got != want {
		t.Errorf("AutostartCommand = %q, want %q", got, want)
	}
	rep, err := in.Install(context.Background())
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if got := h.runKey.values["Tailpaw"]; got != want {
		t.Errorf("Run value = %q, want %q", got, want)
	}
	// The note on how to start it now says the same.
	if notes := strings.Join(rep.Notes, "\n"); !strings.Contains(notes, `"`+winTestExe+`" agent run --data-dir "D:\agent data"`) {
		t.Errorf("the note on how to start it now does not name the data directory: %q", rep.Notes)
	}

	// Windows, as a service: the service's command line, and the directory
	// made for the service's account before the service is registered.
	in, h = newInstaller(t, "windows", Options{Exe: winTestExe, DataDir: dir, Mode: ModeService}, WithElevated(elevated(true)))
	rep, err = in.Install(context.Background())
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if len(h.svc.ops) == 0 || !reflect.DeepEqual(h.svc.ops[0].args, wantArgs) {
		t.Errorf("the service is started with %q, want %q", h.svc.ops[0].args, wantArgs)
	}
	if !reflect.DeepEqual(h.madeDirs, []string{dir}) {
		t.Errorf("the directory made for the service = %q, want %q", h.madeDirs, []string{dir})
	}
	wantSC := `sc.exe create Tailpaw binPath= "\"` + winTestExe + `\" agent run --data-dir \"D:\agent data\"" start= delayed-auto DisplayName= "Tailpaw Agent"`
	if len(rep.Actions) < 2 || rep.Actions[1].Command != wantSC {
		t.Errorf("the service step's command = %q, want %q", rep.Actions[len(rep.Actions)-1].Command, wantSC)
	}

	// The default data directory adds nothing, on either platform.
	for _, o := range []Options{{Exe: winTestExe}, {Exe: winTestExe, DataDir: DefaultDataDir()}} {
		in, _ := newInstaller(t, "windows", o)
		if got := in.AutostartCommand(); got != winRunValue {
			t.Errorf("AutostartCommand with DataDir %q = %q, want %q", o.DataDir, got, winRunValue)
		}
	}

	// Linux: the unit's ExecStart, quoted where systemd would misread it.
	unit := linuxUnit(Options{Exe: "/opt/tailpaw/tailpaw", DataDir: "/srv/agent data"}, "/usr/local/bin:/usr/bin")
	if want := "ExecStart=/opt/tailpaw/tailpaw agent run --data-dir \"/srv/agent data\"\n"; !strings.Contains(unit, want) {
		t.Errorf("the unit lacks %q:\n%s", want, unit)
	}
	unit = linuxUnit(Options{Exe: "/opt/tailpaw/tailpaw"}, "/usr/local/bin:/usr/bin")
	if want := "ExecStart=/opt/tailpaw/tailpaw agent run\n"; !strings.Contains(unit, want) {
		t.Errorf("the unit lacks %q:\n%s", want, unit)
	}
}
