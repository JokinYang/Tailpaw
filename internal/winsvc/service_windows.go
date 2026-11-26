//go:build windows

package winsvc

import (
	"context"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc"
)

// InService reports whether the service manager started this process. It
// is false for a person at a keyboard, for the Run key's start at login and
// for `tailpaw agent start`, none of which has the manager to talk to: for
// those Run would fail, there being no manager on the other end.
func InService() bool {
	in, err := svc.IsWindowsService()
	return err == nil && in
}

// Run runs serve as the service called name, and returns once serve has
// ended or the manager has had it stopped.
//
// The manager is told that the service is starting, and serve is started at
// once. serve calls ready once the agent serves, and only then is the
// manager told that the service runs. So a service the manager lists as
// running serves, and one whose agent could not start is never listed so:
// the manager is told that it stopped, with an exit code for the event log,
// and why is serve's to say in its log, since the service has no terminal.
//
// The service takes Stop and Shutdown from the start, so that a start which
// takes too long can be called off. A stop ends serve's context; the manager
// is told that the stop is under way, and, once serve has ended, that the
// service has stopped.
//
// It returns at once with an error when the process was not started by the
// manager: see InService.
func Run(name string, logf func(format string, args ...any), serve func(ctx context.Context, ready func()) error) error {
	return svc.Run(name, &handler{serve: serve, logf: logf})
}

// startHint is how long the manager is told a start may take. The agent's
// setup is a matter of a second or two; the manager gives a service far
// longer than its hint before it counts a start as hung.
const startHint = 10 * time.Second

// stopWait is how long a stop waits for serve to end once its context has.
// The manager counts a service that does not report itself stopped within
// about half a minute as hung; the process ends when Run returns, whichever
// way this ends. A variable, for the tests to shorten.
var stopWait = 20 * time.Second

// handler is the service, in x/sys/windows/svc's terms.
type handler struct {
	serve func(ctx context.Context, ready func()) error
	logf  func(format string, args ...any)
}

func (h *handler) log(format string, args ...any) {
	if h.logf != nil {
		h.logf(format, args...)
	}
}

// Execute is the service's life. svc.Run calls it once the manager has the
// process, and the service has stopped once it returns. It never returns
// before serve does, or stopWait after the manager asked for a stop.
//
// status is what the service last told the manager it is, and what it
// answers whoever asks in between.
func (h *handler) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	// Told that it is starting, and that it takes a stop even there: a start
	// that takes no stop cannot be called off.
	status := svc.Status{State: svc.StartPending, Accepts: accepted, WaitHint: uint32(startHint / time.Millisecond)}
	changes <- status
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Room for serve's ending, so that it is not lost while Execute is
	// busy with a request of the manager's. up is closed once serve has
	// said it is ready, however many times it says so.
	done := make(chan error, 1)
	up := make(chan struct{})
	var once sync.Once
	go func() {
		done <- h.serve(ctx, func() { once.Do(func() { close(up) }) })
	}()
	var giveUp <-chan time.Time
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case <-up:
			// Closed: nothing more would come of listening for it.
			up = nil
			if status.State != svc.StartPending {
				continue // called off before it came up
			}
			status = svc.Status{State: svc.Running, Accepts: accepted}
			changes <- status
		case <-giveUp:
			h.log("service: did not end within %v of being asked to stop", stopWait)
			return true, 1
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- status
			case svc.Stop, svc.Shutdown:
				if status.State == svc.StopPending {
					continue // being seen to already
				}
				h.log("service: stopping, as the service manager asked")
				cancel()
				// Told that the stop is under way, and how long it may
				// take. Told nothing, the service would look, to whatever
				// asks in the meantime, like one that runs on and ignores
				// the request.
				status = svc.Status{State: svc.StopPending, WaitHint: uint32(stopWait / time.Millisecond)}
				changes <- status
				timer = time.NewTimer(stopWait)
				giveUp = timer.C
			}
		case err := <-done:
			// Ended: on its own, as `tailpaw agent stop` has it; because it
			// could not start or go on; or as the manager asked.
			return exitOf(err)
		}
	}
}

// exitOf is what Execute returns once serve has ended with err: nothing
// wrong, or a service-specific exit code for the event log.
func exitOf(err error) (bool, uint32) {
	if err == nil {
		return false, 0
	}
	return true, 1
}
