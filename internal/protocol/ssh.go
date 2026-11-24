package protocol

import (
	"io"

	"golang.org/x/crypto/ssh"
)

// SessionConn adapts an SSH session channel on which the protocol runs as a
// subsystem to the io.ReadWriteCloser NewConn takes. Closing it sends EOF
// to the subsystem; the session itself is the caller's to close.
//
// Call it right after RequestSubsystem succeeds: once the session has
// started a command, its pipes are no longer available.
func SessionConn(sess *ssh.Session) (io.ReadWriteCloser, error) {
	r, err := sess.StdoutPipe()
	if err != nil {
		return nil, err
	}
	w, err := sess.StdinPipe()
	if err != nil {
		return nil, err
	}
	return &sessionConn{r: r, w: w}, nil
}

type sessionConn struct {
	r io.Reader
	w io.WriteCloser
}

func (c *sessionConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *sessionConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *sessionConn) Close() error                { return c.w.Close() }
