package agentinstall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"strings"
	"testing"

	"tailpaw/internal/agent"
	"tailpaw/internal/protocol"
)

// The fakes stand in for everything a real install would touch: the
// command runner, the registry, the service manager, the file system and
// the running agent. Nothing in these tests reaches the system.

// reply is what the fake runner answers one command.
type reply struct {
	out string
	err error
}

// fakeRunner answers the commands it was told about and remembers every
// call. A command it was not told about succeeds silently.
type fakeRunner struct {
	calls []string
	reps  map[string]*reply
}

func newRunner() *fakeRunner { return &fakeRunner{reps: map[string]*reply{}} }

// will scripts the answer to cmd, the command line as CommandLine renders
// it.
func (r *fakeRunner) will(cmd string) *reply {
	rep := &reply{}
	r.reps[cmd] = rep
	return rep
}

// willErr scripts a failing command.
func (r *fakeRunner) willErr(cmd, out string) *reply {
	rep := r.will(cmd)
	rep.out, rep.err = out, errors.New("exit status 1")
	return rep
}

func (r *fakeRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	cmd := CommandLine(name, args...)
	r.calls = append(r.calls, cmd)
	if rep := r.reps[cmd]; rep != nil {
		return rep.out, rep.err
	}
	return "", nil
}

// ran reports whether a call whose text has part in it was made.
func (r *fakeRunner) ran(part string) bool {
	for _, c := range r.calls {
		if strings.Contains(c, part) {
			return true
		}
	}
	return false
}

// fakeRunKey is the user's Run key as a map.
type fakeRunKey struct {
	values map[string]string
	ops    []string
}

func newRunKey() *fakeRunKey { return &fakeRunKey{values: map[string]string{}} }

func (k *fakeRunKey) Get(name string) (string, bool, error) {
	k.ops = append(k.ops, "get "+name)
	v, ok := k.values[name]
	return v, ok, nil
}

func (k *fakeRunKey) Set(name, command string) error {
	k.ops = append(k.ops, "set "+name+" "+command)
	k.values[name] = command
	return nil
}

func (k *fakeRunKey) Delete(name string) error {
	k.ops = append(k.ops, "delete "+name)
	delete(k.values, name)
	return nil
}

// svcOp is one change the fake service manager was asked for.
type svcOp struct {
	verb string
	name string
	exe  string
	args []string
	cfg  ServiceConfig
}

// fakeServices is the service manager as one service's state.
type fakeServices struct {
	st   ServiceStatus
	ops  []svcOp
	fail map[string]error
	// runningAfterStart is what Start leaves the service as.
	runningAfterStart bool
	// onItsWay is what the status reports say after Start, before the
	// state Start left the service in: the states a service goes through
	// as it comes up.
	onItsWay []string
	// due is onItsWay, from Start on.
	due []string
	// stopState is what Stop leaves it as; "" keeps it as it was.
	stopState string
}

func newServices() *fakeServices {
	return &fakeServices{fail: map[string]error{}, runningAfterStart: true}
}

func (s *fakeServices) Status(name string) (ServiceStatus, error) {
	if len(s.due) > 0 {
		state := s.due[0]
		s.due = s.due[1:]
		return ServiceStatus{Exists: true, Running: state == "RUNNING", State: state}, nil
	}
	return s.st, nil
}

func (s *fakeServices) Create(name, exe string, args []string, cfg ServiceConfig) error {
	s.ops = append(s.ops, svcOp{"create", name, exe, args, cfg})
	if err := s.fail["create"]; err != nil {
		return err
	}
	s.st = ServiceStatus{Exists: true, State: "STOPPED", Command: fmt.Sprintf("%q %s", exe, strings.Join(args, " "))}
	return nil
}

func (s *fakeServices) Reconfig(name, exe string, args []string, cfg ServiceConfig) error {
	s.ops = append(s.ops, svcOp{"reconfig", name, exe, args, cfg})
	if err := s.fail["reconfig"]; err != nil {
		return err
	}
	s.st.Command = fmt.Sprintf("%q %s", exe, strings.Join(args, " "))
	return nil
}

func (s *fakeServices) Start(name string) error {
	s.ops = append(s.ops, svcOp{verb: "start", name: name})
	if err := s.fail["start"]; err != nil {
		return err
	}
	s.due = s.onItsWay
	if s.runningAfterStart {
		s.st.Running, s.st.State = true, "RUNNING"
	} else {
		s.st.Running, s.st.State = false, "STOPPED"
	}
	return nil
}

func (s *fakeServices) Stop(name string) error {
	s.ops = append(s.ops, svcOp{verb: "stop", name: name})
	if err := s.fail["stop"]; err != nil {
		return err
	}
	if s.stopState != "" {
		s.st.State = s.stopState
	}
	s.st.Running = false
	return nil
}

func (s *fakeServices) Delete(name string) error {
	s.ops = append(s.ops, svcOp{verb: "delete", name: name})
	if err := s.fail["delete"]; err != nil {
		return err
	}
	s.st = ServiceStatus{}
	return nil
}

// verbs lists the changes asked of the manager, in order.
func (s *fakeServices) verbs() []string {
	var out []string
	for _, op := range s.ops {
		out = append(out, op.verb)
	}
	return out
}

// fakeFS is a file system as a map.
type fakeFS struct {
	files map[string][]byte
	dirs  []string
}

func newFS() *fakeFS { return &fakeFS{files: map[string][]byte{}} }

func (f *fakeFS) hooks() fsHooks {
	return fsHooks{
		mkdirAll: func(dir string, _ fs.FileMode) error {
			f.dirs = append(f.dirs, dir)
			return nil
		},
		writeFile: func(path string, data []byte, _ fs.FileMode) error {
			f.files[path] = append([]byte(nil), data...)
			return nil
		},
		remove: func(path string) error {
			if _, ok := f.files[path]; !ok {
				return fs.ErrNotExist
			}
			delete(f.files, path)
			return nil
		},
		readFile: func(path string) ([]byte, error) {
			data, ok := f.files[path]
			if !ok {
				return nil, fs.ErrNotExist
			}
			return data, nil
		},
	}
}

// harness is every fake one installer was built with.
type harness struct {
	runner *fakeRunner
	runKey *fakeRunKey
	svc    *fakeServices
	fs     *fakeFS
	// madeDirs are the directories the installer would have made for the
	// service's data, in order. makeDirErr fails that.
	madeDirs   []string
	makeDirErr error
	// dialErr is what reaching the agent's control channel comes to, when
	// no agent is set up to answer it.
	dialErr error
}

// newInstaller builds an Installer for goos on whatever host runs the
// test, wired to fresh fakes. The agent is not running unless a test says
// otherwise.
func newInstaller(t *testing.T, goos string, opts Options, extra ...InstallerOption) (*Installer, *harness) {
	t.Helper()
	h := &harness{runner: newRunner(), runKey: newRunKey(), svc: newServices(), fs: newFS()}
	all := []InstallerOption{
		withGOOS(goos), WithRunner(h.runner), WithRunKey(h.runKey), WithServices(h.svc),
		WithHomeDir("/home/dev"), withFiles(h.fs.hooks()),
		withEnv(func(string) string { return testPath }),
		withUser("dev"),
		WithDialControl(func(context.Context, string) (*protocol.Conn, error) {
			if h.dialErr != nil {
				return nil, h.dialErr
			}
			return nil, errors.New("connection refused")
		}),
		withMakeServiceDir(func(dir string) error {
			h.madeDirs = append(h.madeDirs, dir)
			return h.makeDirErr
		}),
	}
	all = append(all, extra...)
	in, err := New(opts, all...)
	if err != nil {
		t.Fatalf("New(%+v): %v", opts, err)
	}
	return in, h
}

const (
	testPath   = "/usr/local/bin:/usr/bin:/bin"
	testUser   = "dev"
	winTestExe = `C:\Program Files\Tailpaw\tailpaw.exe`
	linTestExe = "/opt/tailpaw/tailpaw"
)

func elevated(yes bool) func() (bool, error) {
	return func() (bool, error) { return yes, nil }
}

// agentOn makes the control channel answer agent.status with st, over a
// real protocol conn on an in-memory pipe.
func agentOn(st agent.ControlStatus) InstallerOption {
	return WithDialControl(func(ctx context.Context, _ string) (*protocol.Conn, error) {
		client, server := net.Pipe()
		peer := protocol.NewConn(server)
		peer.Handle(agent.MethodAgentStatus, func(context.Context, json.RawMessage) (any, error) { return st, nil })
		go peer.Serve(ctx) //nolint:errcheck // ends with the connection
		return protocol.NewConn(client), nil
	})
}

// finding returns the finding whose title has part in it, or nil.
func finding(finds []Finding, part string) *Finding {
	for i := range finds {
		if strings.Contains(finds[i].Title, part) {
			return &finds[i]
		}
	}
	return nil
}

func hasFinding(finds []Finding, severity, part string) bool {
	f := finding(finds, part)
	return f != nil && f.Severity == severity
}

// severityCounts is how many findings there are of each severity.
func severityCounts(finds []Finding) map[string]int {
	out := map[string]int{}
	for _, f := range finds {
		out[f.Severity]++
	}
	return out
}
