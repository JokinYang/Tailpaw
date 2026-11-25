package client

import (
	"context"
	"errors"

	"io"
	"sync"

	"golang.org/x/crypto/ssh"
)

// A terminal session is for a person at a keyboard, or for a client that
// wants a program to believe in one: the device's shell reading what is
// typed as it is typed. It is the classic SSH session with a pseudo
// terminal, on the same connection as everything else this tool does with
// the device.
//
// It is not a task. What the terminal shows is not kept anywhere: it goes
// to the client as it comes and is gone. For a program to read back, and
// to follow after the session that started it is over, there is a task on
// a terminal (PtyOpen).

// defaultTerm is the terminal type asked for when none is named.
const defaultTerm = "xterm-256color"

// TerminalRequest asks the device for a terminal session.
type TerminalRequest struct {
	// Command is what the device's shell is given. Empty starts the shell
	// itself, waiting for input.
	Command string
	// Env is added to the device's environment.
	Env map[string]string
	// Term is the terminal type, as TERM tells programs. Empty means
	// "xterm-256color".
	Term string
	// Cols and Rows are the terminal's size to begin with. Below one
	// means 80 and 24.
	Cols, Rows int
}

// Terminal is a live terminal session. Read is what the device writes to
// the terminal, with its escape sequences; Write is what the user types.
// Both are raw bytes: the local terminal, in raw mode, is the one thing
// that can draw them right.
type Terminal struct {
	sess *ssh.Session
	in   io.WriteCloser
	out  io.Reader
	done chan struct{}
	once sync.Once

	mu   sync.Mutex
	code int
	err  error
}

// OpenTerminal starts a terminal session on the device. The session lasts
// until the program on it exits or Close is called; unlike a task, it ends
// with the connection.
func (s *Session) OpenTerminal(ctx context.Context, req TerminalRequest) (*Terminal, error) {
	if err := ctx.Err(); err != nil {
		return nil, AsError(err)
	}
	if req.Term == "" {
		req.Term = defaultTerm
	}
	t := &Terminal{done: make(chan struct{})}
	var err error
	if t.sess, err = s.ssh.NewSession(); err != nil {
		return nil, failWith(err, ErrRemote, "opening a session on %s: %v", s.device.Name, err)
	}
	ok := false
	defer func() {
		if !ok {
			t.sess.Close() //nolint:errcheck // undoing a failed start
		}
	}()
	if err := t.sess.RequestPty(req.Term, max(req.Rows, 1), max(req.Cols, 1), ssh.TerminalModes{
		ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 14400, ssh.TTY_OP_OSPEED: 14400,
	}); err != nil {
		return nil, failWith(err, ErrUnsupported, "%s does not grant a terminal: %v", s.device.Name, err)
	}
	for k, v := range req.Env {
		// The device's server takes every variable from an enrolled key.
		if err := t.sess.Setenv(k, v); err != nil {
			return nil, failWith(err, ErrRemote, "setting %s on the session: %v", k, err)
		}
	}
	if t.in, err = t.sess.StdinPipe(); err != nil {
		return nil, failWith(err, ErrRemote, "the terminal's input: %v", err)
	}
	if t.out, err = t.sess.StdoutPipe(); err != nil {
		return nil, failWith(err, ErrRemote, "the terminal's output: %v", err)
	}
	if req.Command != "" {
		err = t.sess.Start(req.Command)
	} else {
		err = t.sess.Shell()
	}
	if err != nil {
		return nil, failWith(err, ErrRemote, "starting the terminal session: %v", err)
	}
	ok = true
	go func() {
		defer close(t.done)
		code, werr := terminalExit(t.sess.Wait())
		t.mu.Lock()
		t.code, t.err = code, werr
		t.mu.Unlock()
		t.sess.Close() //nolint:errcheck // it is over
	}()
	return t, nil
}

// terminalExit is the exit status of an ended session: the one the device
// reported, or -1 when the program died of a signal, and 255 when the
// session ended without a word, as OpenSSH reports a connection that was
// cut.
func terminalExit(err error) (int, error) {
	var ee *ssh.ExitError
	var missing *ssh.ExitMissingError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &ee):
		return ee.ExitStatus(), nil
	case errors.As(err, &missing):
		return 255, errors.New("the session ended without an exit status")
	}
	return 255, err
}

// Read reads what the device wrote to the terminal. It returns an error
// once the session has ended and everything has been read.
func (t *Terminal) Read(p []byte) (int, error) { return t.out.Read(p) }

// Write sends what the user types to the terminal.
func (t *Terminal) Write(p []byte) (int, error) { return t.in.Write(p) }

// Resize tells the device the terminal's new size.
func (t *Terminal) Resize(cols, rows int) error {
	if cols < 1 || rows < 1 {
		return fail(ErrInvalid, "a terminal is not %dx%d: both must be at least 1", cols, rows)
	}
	select {
	case <-t.done:
		return ErrClosed
	default:
	}
	if err := t.sess.WindowChange(rows, cols); err != nil {
		return failWith(err, ErrRemote, "resizing the terminal: %v", err)
	}
	return nil
}

// Signal sends a signal to the program on the terminal, by its SSH name:
// "INT", "TERM", "KILL", "HUP", "QUIT"...
func (t *Terminal) Signal(name string) error {
	select {
	case <-t.done:
		return ErrClosed
	default:
	}
	if err := t.sess.Signal(ssh.Signal(name)); err != nil {
		return failWith(err, ErrRemote, "sending %s to the terminal: %v", name, err)
	}
	return nil
}

// Done returns a channel that is closed once the session has ended.
func (t *Terminal) Done() <-chan struct{} { return t.done }

// Wait blocks until the session has ended and returns the program's exit
// status: -1 when it died of a signal, 255 when the session was cut
// without one.
func (t *Terminal) Wait() (int, error) {
	<-t.done
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.code, t.err
}

// Close ends the session: on the device, the program on the terminal is
// ended. It is safe to call more than once, and after the session ended.
func (t *Terminal) Close() error {
	t.once.Do(func() {
		t.in.Close()   //nolint:errcheck // EOF to the program
		t.sess.Close() //nolint:errcheck // and, with the channel, the session
		<-t.done
	})
	return nil
}

// RunStreamed runs a command on an ordinary session channel with its
// streams attached to the caller's: output is written as it arrives, with
// no limit and nothing kept on the device, and stdin is forwarded until
// it ends. It is for a client that is itself a pipe, `tailpaw ssh <device>
// <command> | less`; a program that reads the output back has Exec, and a
// command that must outlive the call has a task.
//
// The exit status is the command's; -1 is a death by signal, and 255 a
// session that was cut before the command said, as when ctx ends.
func (s *Session) RunStreamed(ctx context.Context, command string, env map[string]string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if err := ctx.Err(); err != nil {
		return 255, AsError(err)
	}
	sess, err := s.ssh.NewSession()
	if err != nil {
		return 255, failWith(err, ErrRemote, "opening a session on %s: %v", s.device.Name, err)
	}
	defer sess.Close() //nolint:errcheck // done with it
	for k, v := range env {
		if err := sess.Setenv(k, v); err != nil {
			return 255, failWith(err, ErrRemote, "setting %s on the session: %v", k, err)
		}
	}
	sess.Stdout, sess.Stderr = stdout, stderr
	if stdin != nil {
		sess.Stdin = stdin
	}
	// The caller giving up ends the command on the device with it.
	stop := context.AfterFunc(ctx, func() { sess.Close() }) //nolint:errcheck
	defer stop()
	code, werr := terminalExit(sess.Run(command))
	if ctx.Err() != nil {
		return code, AsError(ctx.Err())
	}
	return code, werr
}
