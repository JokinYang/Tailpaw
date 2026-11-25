package sshserver

import (
	"fmt"
	"io"
	"sync"
	"time"

	gliderssh "github.com/tailscale/gliderssh"

	"tailpaw/internal/audit"
	"tailpaw/internal/shellrun"
	"tailpaw/internal/winproc"
)

// A terminal session is the one kind of session whose program reads what the
// client types as it types it: a shell waiting at a prompt, or an editor.
// It therefore runs attached to a terminal rather than on pipes, and the
// streams, the signals and the window size all travel through that terminal.
//
// The calls on the process follow the order winproc documents, with two
// additions that measuring on Windows called for. A console child's output
// reaches its end only once the terminal has been closed, so the output is
// collected after Close rather than before. And the console host has a last
// word after the program has exited, so the terminal is closed only once
// the output has gone quiet (see runTerminal).

// sessionSlots counts the ordinary sessions that are running at once.
type sessionSlots struct {
	mu      sync.Mutex
	running int
	max     int
}

// acquire takes a slot and reports whether there was one to take.
func (c *sessionSlots) acquire() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running >= c.max {
		return false
	}
	c.running++
	return true
}

// release gives a slot back.
func (c *sessionSlots) release() {
	c.mu.Lock()
	c.running--
	c.mu.Unlock()
}

// admitPty decides whether a session may have a terminal. Only a connection
// authenticated with an enrolled key gets one: a terminal is a shell, and a
// shell is everything a pairing code is kept from.
//
// The callback runs when the pty-req arrives, before any shell or exec
// request, so a first-time tunnel client is still provisional here. It is
// admitted on the same terms as resolve will accept it; should that no
// longer hold when the session comes, handleSession refuses the session, and
// nothing was enrolled for a terminal nobody used.
func (s *Server) admitPty(ctx gliderssh.Context, _ gliderssh.Pty) bool {
	return mayGetFull(ctx)
}

// consoleSettle is how long the terminal's output must have been quiet
// before the terminal is closed after the program has exited. The console
// host needs a few milliseconds to say its last words; see runTerminal.
const consoleSettle = 50 * time.Millisecond

// settleOutput waits until the output has been quiet for quiet, or until
// done closes, or until the limit passes, whichever comes first. written
// receives a token for every piece of output that has arrived, so each
// token restarts the quiet period. A program that keeps producing output
// after its main process has exited, through something it left behind, is
// cut off by the limit rather than waited for.
func settleOutput(done <-chan struct{}, written <-chan struct{}, quiet, limit time.Duration) {
	timer := time.NewTimer(quiet)
	defer timer.Stop()
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	for {
		select {
		case <-done:
			return
		case <-deadline.C:
			return
		case <-written:
			if !timer.Stop() {
				<-timer.C
			}
			timer.Reset(quiet)
		case <-timer.C:
			return
		}
	}
}

// runTerminal runs the session on a terminal: the command when there is
// one, the default shell when there is not. A terminal merges the program's
// stderr into its stdout, so the client sees one stream. winch is the
// session's stream of window size changes, as sess.Pty returns it.
func (s *Server) runTerminal(sess gliderssh.Session, client string, pty gliderssh.Pty, winch <-chan gliderssh.Window) {
	// The terminal decides what the line ends look like, and its output
	// already has them; the library's own translation of \n to \r\n is for
	// a session whose output comes from a pipe, and must not be applied
	// to a second opinion on top of the terminal's. It has to be turned
	// off before the first write.
	sess.DisablePTYEmulation()

	start := time.Now()
	cmd := sess.RawCommand()
	kind := "shell (pty)"
	if cmd != "" {
		kind = "exec " + truncate(cmd, 2048) + " (pty)"
	}
	s.log(s.sessionEvent(sess, client, audit.Event{Outcome: "ok", Detail: kind}))

	end := func(ev audit.Event, code int) {
		ev.DurationMS = time.Since(start).Milliseconds()
		ev.ExitCode = &code
		s.log(s.sessionEvent(sess, client, ev))
	}
	if len(cmd) > maxCommandBytes {
		end(audit.Event{Outcome: "denied", Detail: "command longer than the limit"}, exitTooLong)
		s.finish(sess, audit.Event{}, fmt.Sprintf("tailpaw: the command is longer than %d bytes", maxCommandBytes), exitTooLong)
		return
	}

	opts, err := s.terminalOptions(sess, cmd)
	if err == nil {
		// The child is attached to a terminal instead of to pipes, and
		// has no window of its own: Console cannot be combined with
		// Stdin or NoWindow, and the terminal is the window.
		opts.Stdin, opts.NoWindow = false, false
		opts.Console = &winproc.ConsoleOptions{Cols: pty.Window.Width, Rows: pty.Window.Height}
	}
	var proc *winproc.Process
	if err == nil {
		proc, err = winproc.Start(opts)
	}
	if err != nil {
		end(audit.Event{Outcome: "failed", Detail: "cannot start: " + err.Error()}, exitSpawnError)
		s.finish(sess, audit.Event{}, "tailpaw: cannot start the command: "+err.Error(), exitSpawnError)
		return
	}
	defer proc.Close()

	// Whatever the client types goes to the terminal, until the client
	// closes its side; a terminal's end of input is EOF to the program.
	go func() {
		defer proc.ConsoleIn().Close()
		io.Copy(proc.ConsoleIn(), sess) //nolint:errcheck // a closed channel or pipe ends the copy
	}()

	// The output is read in the background for as long as the terminal is
	// open. On Windows its pipe takes no deadlines, and its end comes with
	// Close, so the one way not to wait on it is not to wait on it here.
	// The stream is taken once: after Close there is none to take.
	out := proc.ConsoleOut()
	outDone := make(chan struct{})
	written := make(chan struct{}, 1) // a token whenever output has reached the client
	go func() {
		defer close(outDone)
		buf := make([]byte, 32*1024)
		for {
			n, err := out.Read(buf)
			if n > 0 {
				if _, werr := sess.Write(buf[:n]); werr != nil {
					return // the client is gone
				}
				select {
				case written <- struct{}{}:
				default:
				}
			}
			if err != nil {
				return // the terminal has been closed
			}
		}
	}()

	// The window follows the client's. The channel is closed by the
	// library when the session channel is closed, and nothing else closes
	// it, so its end is also the one sign that the client has gone away
	// from this session: a session channel closed on its own leaves the
	// connection, and with it the connection's context, running. After the
	// terminal is gone a Resize reports an error that has nobody to be
	// told to, which is why it is not looked at.
	closedByClient := make(chan struct{})
	go func() {
		defer close(closedByClient)
		for win := range winch {
			proc.Resize(win.Width, win.Height) //nolint:errcheck // see above
		}
	}()

	// A signal from the client reaches the program through the terminal,
	// as the same key typed on the client would: the byte is what the
	// terminal turns into the interrupt. SIGTERM, SIGHUP and SIGKILL are
	// not keys; they end the program.
	sigs := make(chan gliderssh.Signal, 16)
	sess.Signals(sigs)
	go func() {
		defer sess.Signals(nil)
		for {
			select {
			case <-sess.Context().Done():
				proc.Kill() //nolint:errcheck
				return
			case <-closedByClient:
				proc.Kill() //nolint:errcheck
				return
			case sig, ok := <-sigs:
				if !ok {
					return
				}
				switch sig {
				case gliderssh.SIGINT:
					io.WriteString(proc.ConsoleIn(), "\x03") //nolint:errcheck
				case gliderssh.SIGQUIT:
					io.WriteString(proc.ConsoleIn(), "\x1c") //nolint:errcheck
				case gliderssh.SIGTERM, gliderssh.SIGHUP, gliderssh.SIGKILL:
					proc.Kill() //nolint:errcheck
					return
				}
			}
		}
	}()

	code, _ := proc.Wait()
	// The program has exited. End whatever it left behind, then give the
	// terminal a moment to finish speaking before it is closed.
	//
	// Wait returns when the program exits, but the terminal's output is
	// written by the console host, which notices the program is gone only
	// then and has its last words to say: a command's final line arrives
	// after the command has exited. Closing the terminal ends the console
	// host, and takes whatever it had not written yet with it (measured
	// on Windows: a lost final line in three of four runs). So the output
	// is left alone until it has gone quiet, which takes a few
	// milliseconds, rather than closed at the first sign of the exit.
	proc.Kill() //nolint:errcheck // nothing left is the good case
	settleOutput(outDone, written, consoleSettle, drainGrace)
	// Closing the terminal is what releases the output: a reader of it
	// sees the end only now, and what is still in it is the tail.
	proc.Close()
	select {
	case <-outDone:
	case <-time.After(drainGrace):
	}

	// A program that died of a signal reports -1 on Unix; a status that
	// is not a status is reported as a plain failure.
	if code < 0 {
		code = 1
	}
	sess.Exit(code) //nolint:errcheck
	end(audit.Event{Outcome: "ok"}, code)
}

// terminalOptions returns the options that start the session's program on a
// terminal. With a command, the shell is invoked the way shellrun always
// invokes it, which works the same on a terminal. Without one, the shell
// itself is what the client asked for and has to be started interactively;
// shellrun only ever starts a shell to run a script in it, so that
// invocation is composed here. The caller sets the terminal and its size.
func (s *Server) terminalOptions(sess gliderssh.Session, cmd string) (winproc.Options, error) {
	if cmd != "" {
		opts, err := shellrun.Prepare(shellrun.Spec{
			Shell:  s.opts.DefaultShell,
			Script: cmd,
			Env:    sessionEnv(sess),
		})
		if err != nil {
			return winproc.Options{}, err
		}
		// A script runs without a window; on a terminal the terminal is
		// the window, and Console cannot be combined with NoWindow.
		opts.NoWindow, opts.Stdin = false, false
		return opts, nil
	}
	return interactiveShell(s.opts.DefaultShell, sessionEnv(sess))
}
