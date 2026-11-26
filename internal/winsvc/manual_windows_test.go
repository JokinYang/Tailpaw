//go:build windows

package winsvc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// TestMain lets this test binary be a service as well as a test: the real
// service manager starts it in TestManualRealService, and then it is the
// helper below, since the manager starts only what it started.
func TestMain(m *testing.M) {
	if !InService() {
		os.Exit(m.Run())
	}
	os.Exit(asService(os.Args[1:]))
}

// asService is the test binary as the service of TestManualRealService. It
// is told its name as registered (the manager brings a process together
// with its dispatcher by that), where to leave its traces, and whether to
// end on its own.
func asService(args []string) int {
	var name, stamp string
	fail := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--name":
			if i+1 < len(args) {
				name = args[i+1]
			}
		case "--stamp":
			if i+1 < len(args) {
				stamp = args[i+1]
			}
		case "--fail":
			fail = true
		}
	}
	if name == "" || stamp == "" {
		return 2
	}
	logf, closeLog := appendFile(filepath.Join(stamp, "service.log"))
	defer closeLog()
	err := Run(name, logf, func(ctx context.Context, ready func()) error {
		os.WriteFile(filepath.Join(stamp, "served"), []byte("yes"), 0o600) //nolint:errcheck // the test reads it
		if fail {
			// Ended before it came up, as one that cannot start does:
			// the manager must never have been told that it runs.
			return errors.New("it could not go on")
		}
		ready()
		<-ctx.Done()
		os.WriteFile(filepath.Join(stamp, "stopped"), []byte("yes"), 0o600) //nolint:errcheck
		return nil
	})
	logf("service: Run returned %v", err)
	if err != nil {
		return 1
	}
	return 0
}

func appendFile(path string) (func(string, ...any), func()) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return func(string, ...any) {}, func() {}
	}
	return func(format string, args ...any) {
		f.WriteString(time.Now().Format(time.RFC3339) + " " + fmt.Sprintf(format, args...) + "\n") //nolint:errcheck
	}, func() { f.Close() } //nolint:errcheck
}

// TestManualRealService is Run against the real service manager. It is the
// one thing here a test cannot make up for, and it changes the machine: it
// registers a service, starts it twice, and deletes it. So it runs only
// when asked for, from an administrator:
//
//	$env:TAILPAW_TEST_SERVICE=1
//	go test ./internal/winsvc/ -run TestManualRealService -v
//
// It leaves nothing behind but a temporary directory. Without the variable
// it is skipped; without the administrator rights it says so and skips.
func TestManualRealService(t *testing.T) {
	if os.Getenv("TAILPAW_TEST_SERVICE") == "" {
		t.Skip("registers a real Windows service: set TAILPAW_TEST_SERVICE=1 and run from an administrator")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	m, err := mgr.Connect()
	if err != nil {
		t.Skipf("the service manager cannot be reached from here (%v): run from an administrator", err)
	}
	defer m.Disconnect() //nolint:errcheck
	name := fmt.Sprintf("tailpaw-test-%d", os.Getpid())
	s, err := m.CreateService(name, exe, mgr.Config{
		ServiceType:  windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:    mgr.StartManual,
		ErrorControl: mgr.ErrorNormal,
	})
	if err != nil {
		t.Fatalf("registering %s: %v", name, err)
	}
	t.Cleanup(func() {
		s.Delete() //nolint:errcheck // whatever is left of it
		s.Close()  //nolint:errcheck
	})
	waitFile := func(path string) {
		t.Helper()
		deadline := time.Now().Add(60 * time.Second)
		for {
			if _, err := os.Stat(path); err == nil {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("the service did not leave %s in a minute; the manager says %+v", filepath.Base(path), statusOf(t, s))
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// Stopped by the manager, as `sc stop` has it: the agent's context
	// ends, and the service reports a clean stop.
	stamp := t.TempDir()
	if err := s.Start("--name", name, "--stamp", stamp); err != nil {
		t.Fatalf("starting the service: %v", err)
	}
	waitFile(filepath.Join(stamp, "served"))
	// The trace is left just before the agent says it is up, and Running
	// is what the manager is told then: asked until it says so.
	became(t, s, svc.Running)
	if _, err := s.Control(svc.Stop); err != nil {
		t.Fatalf("asking for a stop: %v", err)
	}
	waitFile(filepath.Join(stamp, "stopped"))
	st := stopped(t, s)
	if st.Win32ExitCode != 0 || st.ServiceSpecificExitCode != 0 {
		t.Errorf("the service stopped with exit codes %d and %d, want a clean stop", st.Win32ExitCode, st.ServiceSpecificExitCode)
	}

	// Ended on its own, as one that cannot go on does: reported as
	// failed, with what Run was given.
	stamp = t.TempDir()
	if err := s.Start("--name", name, "--stamp", stamp, "--fail"); err != nil {
		t.Fatalf("starting the service again: %v", err)
	}
	waitFile(filepath.Join(stamp, "served"))
	st = stopped(t, s)
	if st.Win32ExitCode != uint32(windows.ERROR_SERVICE_SPECIFIC_ERROR) || st.ServiceSpecificExitCode != 1 {
		t.Errorf("the service that could not go on stopped with exit codes %d and %d, want the service-specific error and 1", st.Win32ExitCode, st.ServiceSpecificExitCode)
	}
	if _, err := os.Stat(filepath.Join(stamp, "stopped")); err == nil {
		t.Error("a service that ended on its own left a trace of being stopped: it was never asked to")
	}
}

// became waits for the manager to report the service in state, and gives
// up as soon as it reports the service stopped instead.
func became(t *testing.T, s *mgr.Service, state svc.State) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		st := statusOf(t, s)
		if st.State == state {
			return
		}
		if st.State == svc.Stopped || time.Now().After(deadline) {
			t.Fatalf("the service is %v, want %v", st.State, state)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// statusOf is what the manager says of the service right now.
func statusOf(t *testing.T, s *mgr.Service) svc.Status {
	t.Helper()
	st, err := s.Query()
	if err != nil {
		t.Fatalf("asking the manager for the service's state: %v", err)
	}
	return st
}

// stopped waits for the manager to report the service stopped.
func stopped(t *testing.T, s *mgr.Service) svc.Status {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		st := statusOf(t, s)
		if st.State == svc.Stopped {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("the service is still %v a minute on", st.State)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
