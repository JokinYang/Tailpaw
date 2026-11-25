package client

import (
	"context"
	"io"
	"net"
	"strconv"
	"sync"
)

// Forward is a local port that leads to a port on the device's loopback
// interface, as "ssh -L" does it.
type Forward struct {
	LocalAddr  string `json:"local_addr"`
	RemotePort int    `json:"remote_port"`
	device     string

	s      *Session
	ln     net.Listener
	mu     sync.Mutex
	closed bool
}

// Forward listens on bind ("" is 127.0.0.1) at localPort (0 picks a free
// one) and forwards every connection to the device's own remotePort.
func (s *Session) Forward(ctx context.Context, bind string, localPort, remotePort int) (*Forward, error) {
	if remotePort <= 0 || remotePort > 65535 {
		return nil, fail(ErrInvalid, "the remote port must be between 1 and 65535")
	}
	if bind == "" {
		bind = "127.0.0.1"
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(bind, strconv.Itoa(localPort)))
	if err != nil {
		return nil, failWith(err, ErrRemote, "listening on %s: %v", net.JoinHostPort(bind, strconv.Itoa(localPort)), err)
	}
	f := &Forward{LocalAddr: ln.Addr().String(), RemotePort: remotePort, device: s.device.Name, s: s, ln: ln}
	go f.serve(ctx)
	return f, nil
}

func (f *Forward) serve(ctx context.Context) {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			remote, err := f.s.ssh.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(f.RemotePort)))
			if err != nil {
				return
			}
			defer remote.Close()
			pipe(conn, remote)
		}(conn)
	}
}

// Close stops listening. Connections in flight are left to finish.
func (f *Forward) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	return f.ln.Close()
}

// pipe copies both ways until both directions finish, then closes both.
func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); io.Copy(a, b) }() //nolint:errcheck // a failed copy ends the session's use of the connection
	go func() { defer wg.Done(); io.Copy(b, a) }() //nolint:errcheck
	wg.Wait()
}
