//go:build windows

package winsvc

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// The handler is tested against the two channels the service manager would
// hold at its other ends, since the manager itself starts only what it
// started: Run cannot be called from a test. What is left to the real
// manager is the one call svc.Run makes to introduce the process.

// service is a handler under way, with pipes for the manager's channels.
type service struct {
	requests chan svc.ChangeRequest
	changes  chan svc.Status
	ended    chan outcome
	// started is closed once serve is under way, and ready is then what
	// it was given to say it serves with.
	started chan struct{}
	ready   func()
	// out is what the handler told the manager at the end, once the test
	// has heard it. broughtUp says its first word was listened to.
	out       *outcome
	broughtUp bool
}

// outcome is what the handler tells the manager at the end.
type outcome struct {
	failed bool
	code   uint32
}

func start(t *testing.T, serve func(ctx context.Context, ready func()) error) *service {
	t.Helper()
	s := &service{requests: make(chan svc.ChangeRequest), changes: make(chan svc.Status), ended: make(chan outcome, 1), started: make(chan struct{})}
	go func() {
		failed, code := (&handler{serve: func(ctx context.Context, ready func()) error {
			s.ready = ready
			close(s.started)
			return serve(ctx, ready)
		}}).Execute(nil, s.requests, s.changes)
		s.ended <- outcome{failed, code}
	}()
	t.Cleanup(func() {
		// Whatever the test left is stopped and waited for, so that
		// nothing runs on into the next one: asked to stop until it takes
		// it, heard out while it ends. A handler that was never brought
		// up is told nothing: it would be waiting to say that it is
		// starting, with nobody to tell.
		if s.out != nil || !s.broughtUp {
			return
		}
		for {
			select {
			case out := <-s.ended:
				s.out = &out
				return
			case <-s.changes:
			case s.requests <- svc.ChangeRequest{Cmd: svc.Stop}:
			case <-time.After(10 * time.Second):
				t.Error("the service never told the manager it stopped")
				return
			}
		}
	})
	return s
}

// serving is a service whose agent is up as soon as it is started, for the
// tests about what goes on once it runs.
func serving(t *testing.T, serve func(context.Context) error) *service {
	t.Helper()
	return start(t, func(ctx context.Context, ready func()) error {
		ready()
		return serve(ctx)
	})
}

// status is the next thing the service told the manager.
func (s *service) status(t *testing.T) svc.Status {
	t.Helper()
	select {
	case st := <-s.changes:
		return st
	case <-time.After(5 * time.Second):
		t.Fatal("the manager was told nothing for five seconds")
		return svc.Status{}
	}
}

// told checks whether the service told the manager something meanwhile.
func (s *service) told() (svc.Status, bool) {
	select {
	case st := <-s.changes:
		return st, true
	default:
		return svc.Status{}, false
	}
}

// beginning waits for the service to begin: told that it is starting, and
// taking a stop even there.
func (s *service) beginning(t *testing.T) svc.Status {
	t.Helper()
	st := s.status(t)
	s.broughtUp = true
	if st.State != svc.StartPending || st.Accepts != svc.AcceptStop|svc.AcceptShutdown || st.WaitHint == 0 {
		t.Fatalf("the first thing told to the manager is %+v, want StartPending, taking Stop and Shutdown, and how long it may take", st)
	}
	<-s.started
	return st
}

// running waits for the service to come up: told that it runs.
func (s *service) running(t *testing.T) svc.Status {
	t.Helper()
	st := s.status(t)
	if st.State != svc.Running || st.Accepts != svc.AcceptStop|svc.AcceptShutdown {
		t.Fatalf("told the manager %+v, want Running and taking Stop and Shutdown", st)
	}
	return st
}

// up waits for the service to come up: starting, then running.
func (s *service) up(t *testing.T) svc.Status {
	t.Helper()
	s.beginning(t)
	return s.running(t)
}

// askedToStop sends a Stop or a shutdown, and waits for the manager to be
// told that the stop is under way.
func (s *service) askedToStop(t *testing.T, cmd svc.Cmd) svc.Status {
	t.Helper()
	select {
	case s.requests <- svc.ChangeRequest{Cmd: cmd}:
	case <-time.After(5 * time.Second):
		t.Fatal("the service takes no request: it has ended, or is not listening")
	}
	st := s.status(t)
	if st.State != svc.StopPending || st.Accepts != 0 || st.WaitHint == 0 {
		t.Errorf("asked to stop, told the manager %+v, want StopPending, taking nothing more, and how long it may take", st)
	}
	return st
}

// outcome waits for the service to end and returns what it told the manager.
func (s *service) outcome(t *testing.T) outcome {
	t.Helper()
	select {
	case out := <-s.ended:
		s.out = &out
		return out
	case <-time.After(10 * time.Second):
		t.Fatal("the service never told the manager it stopped")
		return outcome{}
	}
}

func TestServiceComesUpRunning(t *testing.T) {
	atWork := make(chan struct{})
	s := serving(t, func(ctx context.Context) error {
		close(atWork)
		<-ctx.Done()
		return nil
	})
	if st := s.up(t); st.WaitHint != 0 {
		t.Errorf("running, told the manager %+v: a wait hint is for what is still pending", st)
	}
	select {
	case <-atWork:
	case <-time.After(5 * time.Second):
		t.Fatal("the agent was never started")
	}
}

// TestServiceRunsOnlyOnceTheAgentIsUp: the manager is told that the service
// runs when the agent says it serves, and not before. Asked meanwhile, it
// says it is still starting.
func TestServiceRunsOnlyOnceTheAgentIsUp(t *testing.T) {
	s := start(t, func(ctx context.Context, ready func()) error {
		<-ctx.Done()
		return nil
	})
	starting := s.beginning(t)
	if starting.WaitHint != uint32(startHint/time.Millisecond) {
		t.Errorf("told the manager a start may take %d ms, want %d", starting.WaitHint, startHint/time.Millisecond)
	}
	select {
	case st := <-s.changes:
		t.Fatalf("the agent not up yet, told the manager %+v", st)
	case <-time.After(300 * time.Millisecond):
	}
	s.requests <- svc.ChangeRequest{Cmd: svc.Interrogate}
	if st := s.status(t); st != starting {
		t.Errorf("asked while starting, told the manager %+v, want %+v again", st, starting)
	}
	s.ready()
	s.running(t)
	if st, yes := s.told(); yes {
		t.Errorf("said ready once, told the manager a second time: %+v", st)
	}
}

// TestServiceStoppedWhileItIsStillStarting: a start that takes too long can
// be called off. The agent's context ends, and the service is reported
// stopped cleanly, having never been told to run.
func TestServiceStoppedWhileItIsStillStarting(t *testing.T) {
	for _, cmd := range []svc.Cmd{svc.Stop, svc.Shutdown} {
		saw := make(chan error, 1)
		s := start(t, func(ctx context.Context, ready func()) error {
			<-ctx.Done()
			saw <- ctx.Err()
			return nil
		})
		s.beginning(t)
		s.askedToStop(t, cmd)
		if err := <-saw; !errors.Is(err, context.Canceled) {
			t.Errorf("%v: the agent's context ended with %v, want Canceled", cmd, err)
		}
		if out := s.outcome(t); out.failed || out.code != 0 {
			t.Errorf("%v: told the manager %+v, want a clean stop", cmd, out)
		}
		if st, yes := s.told(); yes {
			t.Errorf("%v: told the manager %+v on the way out, want nothing more", cmd, st)
		}
	}
}

// TestServiceThatEndsBeforeItIsUpIsReported: an agent that cannot start
// ends before it is ever up. The manager is told the service stopped, as
// failed, and never that it ran.
func TestServiceThatEndsBeforeItIsUpIsReported(t *testing.T) {
	s := start(t, func(context.Context, func()) error { return errors.New("the port is taken") })
	s.beginning(t)
	if out := s.outcome(t); !out.failed || out.code == 0 {
		t.Errorf("an agent that could not start was reported as %+v, want failed", out)
	}
	if st, yes := s.told(); yes {
		t.Errorf("told the manager %+v, want never that it runs", st)
	}
}

// TestServiceStopsWhenTheManagerAsks is what `sc stop`, the Services window
// and a shutdown do. The agent's context ends, the manager is told that the
// stop is under way, and then that the service stopped cleanly.
func TestServiceStopsWhenTheManagerAsks(t *testing.T) {
	for _, cmd := range []svc.Cmd{svc.Stop, svc.Shutdown} {
		saw := make(chan error, 1)
		s := serving(t, func(ctx context.Context) error {
			<-ctx.Done()
			saw <- ctx.Err()
			return nil
		})
		s.up(t)
		s.askedToStop(t, cmd)
		if err := <-saw; !errors.Is(err, context.Canceled) {
			t.Errorf("%v: the agent's context ended with %v, want Canceled", cmd, err)
		}
		if out := s.outcome(t); out.failed || out.code != 0 {
			t.Errorf("%v: told the manager %+v, want a clean stop", cmd, out)
		}
	}
}

// TestStopWaitsForTheAgentToEnd: the manager is not told the service has
// stopped while the agent is still ending, or it would start another one
// over it. It is told that the stop is under way.
func TestStopWaitsForTheAgentToEnd(t *testing.T) {
	let := make(chan struct{})
	s := serving(t, func(ctx context.Context) error {
		<-ctx.Done()
		<-let
		return nil
	})
	s.up(t)
	if st := s.askedToStop(t, svc.Stop); st.WaitHint != uint32(stopWait/time.Millisecond) {
		t.Errorf("the manager is told the stop may take %d ms, want %d", st.WaitHint, stopWait/time.Millisecond)
	}
	select {
	case <-s.ended:
		t.Fatal("the manager was told the service stopped while the agent was still ending")
	case <-time.After(300 * time.Millisecond):
	}
	close(let)
	if out := s.outcome(t); out.failed || out.code != 0 {
		t.Errorf("told the manager %+v, want a clean stop", out)
	}
}

// TestStopAnswersAnInterrogateWhileTheAgentEnds: while a long stop is under
// way, the manager is told so each time it asks, and never that the service
// runs on; a second stop is not a second request to see to.
func TestStopAnswersAnInterrogateWhileTheAgentEnds(t *testing.T) {
	let := make(chan struct{})
	s := serving(t, func(ctx context.Context) error {
		<-ctx.Done()
		<-let
		return nil
	})
	s.up(t)
	stopping := s.askedToStop(t, svc.Stop)
	for range 2 {
		s.requests <- svc.ChangeRequest{Cmd: svc.Interrogate}
		if st := s.status(t); st != stopping {
			t.Errorf("asked during the stop, told the manager %+v, want %+v again", st, stopping)
		}
	}
	s.requests <- svc.ChangeRequest{Cmd: svc.Stop}
	close(let)
	if out := s.outcome(t); out.failed || out.code != 0 {
		t.Errorf("told the manager %+v, want a clean stop", out)
	}
}

// TestStopThatTheAgentIgnoresEndsAnyway: an agent that does not come to an
// end is not going to. The manager is told the service stopped, as failed,
// and the process ends with Run.
func TestStopThatTheAgentIgnoresEndsAnyway(t *testing.T) {
	keep := stopWait
	stopWait = 50 * time.Millisecond
	defer func() { stopWait = keep }()
	s := serving(t, func(ctx context.Context) error {
		<-ctx.Done()
		<-make(chan struct{}) // never
		return nil
	})
	s.up(t)
	s.askedToStop(t, svc.Stop)
	if out := s.outcome(t); !out.failed || out.code == 0 {
		t.Errorf("told the manager %+v, want a stop that failed", out)
	}
}

func TestServiceAnswersAnInterrogate(t *testing.T) {
	s := serving(t, func(ctx context.Context) error { <-ctx.Done(); return nil })
	running := s.up(t)
	s.requests <- svc.ChangeRequest{Cmd: svc.Interrogate}
	if st := s.status(t); st != running {
		t.Errorf("answered an interrogate with %+v, want %+v", st, running)
	}
}

// TestServiceThatEndsOnItsOwnIsReported: `tailpaw agent stop` ends the agent
// from within, and so does whatever keeps it from going on. The manager
// hears of both, the first as a clean stop and the second as failed, which
// is what the event log shows.
func TestServiceThatEndsOnItsOwnIsReported(t *testing.T) {
	s := serving(t, func(context.Context) error { return nil })
	s.up(t)
	if out := s.outcome(t); out.failed || out.code != 0 {
		t.Errorf("an agent that stopped cleanly was reported as %+v", out)
	}
	s = serving(t, func(context.Context) error { return errors.New("the port is taken") })
	s.up(t)
	if out := s.outcome(t); !out.failed || out.code == 0 {
		t.Errorf("an agent that could not go on was reported as %+v, want failed", out)
	}
}

// TestNotInServiceHere: a test run is a person's process or a shell's, and
// Run is not for it.
func TestNotInServiceHere(t *testing.T) {
	if InService() {
		t.Fatal("a test run was taken for one the service manager started")
	}
}

// TestRunOutsideTheManagerFailsAtOnce: called from a process the manager
// did not start, Run does not hang waiting for a manager that is not
// there. It comes back at once with a refusal, and serve is never
// started. That the call reaches the real manager when there is one is
// TestManualRealService's to say.
func TestRunOutsideTheManagerFailsAtOnce(t *testing.T) {
	var served atomic.Bool
	began := time.Now()
	err := Run("tailpaw-not-a-service", nil, func(context.Context, func()) error {
		served.Store(true)
		return nil
	})
	if err == nil {
		t.Fatal("Run went through in a process the service manager did not start")
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("Run took %v to come back", took)
	}
	if served.Load() {
		t.Error("serve was started with no service manager to run it under")
	}
	var errno windows.Errno
	if errors.As(err, &errno) {
		t.Logf("refused with %v (%d)", errno, uintptr(errno))
	}
}
