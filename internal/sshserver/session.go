package sshserver

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
	gliderssh "github.com/tailscale/gliderssh"

	"tailpaw/internal/audit"
	"tailpaw/internal/sftpwire"
	"tailpaw/internal/shellrun"
)

// Exit codes the server reports on its own account, as OpenSSH does.
const (
	exitSpawnError = 127 // the command could not be started
	exitTooLong    = 126 // the command is longer than the server will run, or the session found no room
)

// maxCommandBytes caps the command line of an ordinary SSH session. The
// limit is what a Windows process command line can carry once PowerShell
// has encoded the script.
const maxCommandBytes = 8 << 10

// maxAuditedCommand is how much of a command the audit trail carries.
const maxAuditedCommand = 2048

// drainGrace is how long output is still collected after the command has
// exited. A process the command started can escape the kill by moving to
// its own session while holding the streams, and the session must not wait
// for it forever.
const drainGrace = 2 * time.Second

// handleSession serves one session channel that runs a command or a shell.
//
// A session that is not allowed is accepted and then ends with a message on
// stderr and a failing exit status, which every client understands; a
// request refused without a word leaves some client libraries waiting.
// The message is how the client learns why: it reads it when the session
// ends before it could do anything.
func (s *Server) handleSession(sess gliderssh.Session) {
	lvl, client := s.resolve(sess.Context())
	pty, winch, hasPty := sess.Pty()
	switch {
	case lvl == authNone:
		// A key that was not enrolled on the spot, which on this device
		// past its first day takes the device's approval.
		s.refuse(sess, client, "the device refused this key: it is not enrolled, and was not approved")
		return
	case sess.RawCommand() == "" && !hasPty:
		// A shell with no terminal has nothing to run: it would read a
		// pipe nobody writes to and exit at once.
		s.refuse(sess, client, "interactive shells are not available yet; run a command instead")
		return
	case lvl != authFull:
		s.refuse(sess, client, "this connection was authenticated with a pairing code and may only enroll a key, through the tailpaw subsystem")
		return
	}
	if !s.slots.acquire() {
		s.refuseOverCap(sess, client)
		return
	}
	defer s.slots.release()
	if hasPty {
		s.runTerminal(sess, client, pty, winch)
		return
	}
	s.runCommand(sess, client)
}

// refuseOverCap ends a session that found every slot taken. The code is the
// one OpenSSH uses for a command it will not run, as for an over-long one.
func (s *Server) refuseOverCap(sess gliderssh.Session, client string) {
	reason := fmt.Sprintf("too many sessions are running; the limit is %d", s.opts.MaxSessions)
	s.log(s.sessionEvent(sess, client, audit.Event{Outcome: "denied", Detail: reason}))
	s.finish(sess, audit.Event{}, "tailpaw: "+reason, exitTooLong)
}

// serveSubsystem serves the named subsystem on a session channel. It is
// registered for "sftp", for "tailpaw" and as the fallback for every other
// name, so that an unknown subsystem is told so instead of having its
// request refused without an explanation.
func (s *Server) serveSubsystem(sess gliderssh.Session, name string) {
	lvl, client := s.resolve(sess.Context())
	if lvl == authNone && name != "" {
		// The connection got through the handshake with a key the device
		// was going to decide about, and decided against: say so here,
		// where the client reads it, rather than ending the session
		// without a word.
		s.refuse(sess, client, "the device refused this key: it is not enrolled, and was not approved")
		return
	}
	switch name {
	case "sftp":
		if lvl != authFull {
			s.refuse(sess, client, "SFTP requires an enrolled key")
			return
		}
		s.handleSFTP(sess, client)
	case TailpawSubsystem:
		// A restricted session exists to reach this: enrolling a key is
		// the one thing a pairing code is good for.
		if s.opts.Tailpaw == nil {
			s.refuse(sess, client, "the tailpaw subsystem is not available")
			return
		}
		s.log(s.sessionEvent(sess, client, audit.Event{Outcome: "ok", Detail: "subsystem tailpaw"}))
		s.opts.Tailpaw(sess) // it sends its own exit status
	default:
		s.refuse(sess, client, "unknown subsystem "+truncate(name, 64))
	}
}

// sessionEvent returns an audit event describing the session, to be
// completed by the caller.
func (s *Server) sessionEvent(sess gliderssh.Session, client string, ev audit.Event) audit.Event {
	src := sourceOf(sess.Context())
	ev.Type = "session"
	ev.Origin, ev.Remote, ev.User, ev.Client, ev.Peer = src.Origin.String(), src.Remote, sess.User(), client, src.Peer
	return ev
}

// refuse records why a session is not allowed and ends it with the reason
// on stderr and a failing exit status.
func (s *Server) refuse(sess gliderssh.Session, client, reason string) {
	s.log(s.sessionEvent(sess, client, audit.Event{Outcome: "denied", Detail: reason}))
	s.finish(sess, audit.Event{}, "tailpaw: "+reason, 1)
}

// finish ends a session with a message on stderr and an exit status.
func (s *Server) finish(sess gliderssh.Session, ev audit.Event, msg string, code int) {
	if ev.Type != "" {
		s.log(s.sessionEvent(sess, "", ev))
	}
	io.WriteString(sess.Stderr(), msg+"\r\n") //nolint:errcheck // nothing can be done about a closed channel
	sess.CloseWrite()                         //nolint:errcheck
	sess.Exit(code)                           //nolint:errcheck
}

// handleSFTP serves the filesystem the session's user can already reach
// with a command. Relative paths resolve against the home directory, as
// they do with OpenSSH's sftp-server.
func (s *Server) handleSFTP(sess gliderssh.Session, client string) {
	s.log(s.sessionEvent(sess, client, audit.Event{Outcome: "ok", Detail: "subsystem sftp"}))
	start := time.Now()
	var opts []sftp.ServerOption
	if home, err := os.UserHomeDir(); err == nil {
		opts = append(opts, sftp.WithServerWorkingDirectory(home))
	}
	// On Windows the requests are read through sftpwire, so that a client
	// which names a file as a person writes it, "C:/x", reaches the file:
	// the server would take that for a relative path. It wants "/C:/x",
	// which is what that becomes.
	var rwc io.ReadWriteCloser = sess
	if runtime.GOOS == "windows" {
		rwc = struct {
			io.Reader
			io.WriteCloser
		}{sftpwire.NewReader(sess), sess}
		opts = append(opts, sftp.WindowsRootEnumeratesDrives())
	}
	srv, err := sftp.NewServer(rwc, opts...)
	if err != nil {
		s.finish(sess, audit.Event{Outcome: "failed", Detail: "sftp: " + err.Error()}, "tailpaw: cannot start the SFTP server", exitSpawnError)
		return
	}
	err = srv.Serve()
	if errors.Is(err, io.EOF) {
		err = nil
	}
	// The exit status has to go out before the channel closes: sent after,
	// it is lost, and scp reports a successful transfer as failed.
	// (From tailcat's tailcat_sftp.go. Copyright (c) Tailscale Inc & contributors, BSD-3-Clause.)
	code := 0
	ev := audit.Event{Detail: "subsystem sftp"}
	switch {
	case err != nil:
		code, ev.Outcome, ev.Detail = 1, "failed", "subsystem sftp: "+err.Error()
	default:
		ev.Outcome = "ok"
	}
	// Recorded before the exit status goes out, which still has to go out
	// before the channel closes (see above).
	ev.DurationMS = time.Since(start).Milliseconds()
	ev.ExitCode = &code
	s.log(s.sessionEvent(sess, client, ev))
	sess.Exit(code) //nolint:errcheck
	srv.Close()
}

// sessionEnv turns the environment the client asked for into entries for
// the command. The peer is authenticated, so its requests are honored.
func sessionEnv(sess gliderssh.Session) []string {
	var env []string
	for _, kv := range sess.Environ() {
		if key, _, ok := strings.Cut(kv, "="); ok && key != "" {
			env = append(env, kv)
		}
	}
	return env
}

// runCommand runs the command of an ordinary SSH session and reports its
// exit status. The command's whole process tree belongs to the session:
// it is ended when the command exits, and sooner if the client goes away
// or interrupts. Anything meant to outlive the session is a task.
func (s *Server) runCommand(sess gliderssh.Session, client string) {
	start := time.Now()
	cmd := sess.RawCommand()
	s.log(s.sessionEvent(sess, client, audit.Event{Outcome: "ok", Detail: "exec " + truncate(cmd, maxAuditedCommand)}))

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

	proc, err := shellrun.Start(shellrun.Spec{
		Shell:  s.opts.DefaultShell,
		Script: cmd,
		Env:    sessionEnv(sess),
		Stdin:  true,
	})
	if err != nil {
		end(audit.Event{Outcome: "failed", Detail: "cannot start: " + err.Error()}, exitSpawnError)
		s.finish(sess, audit.Event{}, "tailpaw: cannot start the command: "+err.Error(), exitSpawnError)
		return
	}
	defer proc.Close()
	gone := sessionGone(sess)

	// Whatever the client sends, until it closes its side.
	go func() {
		defer proc.Stdin().Close()
		io.Copy(proc.Stdin(), sess) //nolint:errcheck // a closed channel or pipe ends the copy
	}()

	// An interrupt or a lost client ends the command. Without a terminal
	// there is no console to deliver a Ctrl-C to, so signals are taken to
	// mean "stop".
	sigs := make(chan gliderssh.Signal, 16)
	sess.Signals(sigs)
	go func() {
		defer sess.Signals(nil)
		for {
			select {
			case <-gone:
				proc.Kill() //nolint:errcheck
				return
			case sig, ok := <-sigs:
				if !ok {
					return
				}
				switch sig {
				case gliderssh.SIGINT, gliderssh.SIGTERM, gliderssh.SIGKILL, gliderssh.SIGHUP, gliderssh.SIGQUIT:
					proc.Kill() //nolint:errcheck
					return
				}
			}
		}
	}()

	var open atomic.Int32
	open.Store(2)
	pumps := make(chan struct{})
	pump := func(dst io.Writer, src io.Reader) {
		io.Copy(dst, src) //nolint:errcheck // a failed write means the client is gone
		if open.Add(-1) == 0 {
			close(pumps)
		}
	}
	go pump(sess, proc.Stdout())
	go pump(sess.Stderr(), proc.Stderr())

	code, _ := proc.Wait()
	// The command has exited. End whatever it left behind, which also
	// releases the streams, then collect what is still in them.
	proc.Kill() //nolint:errcheck // nothing left is the good case
	select {
	case <-pumps:
	case <-time.After(drainGrace):
	}
	proc.Close()

	sess.CloseWrite() //nolint:errcheck // EOF
	// The record of how the session ended goes into the audit trail before
	// the client is told how it ended: whoever acts on the exit status and
	// then reads the trail finds it there.
	end(audit.Event{Outcome: "ok", Detail: ""}, code)
	sess.Exit(code) //nolint:errcheck
}
