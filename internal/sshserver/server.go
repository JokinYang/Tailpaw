// Package sshserver is the agent's SSH server: the one door through which a
// client reaches the device, whether it arrives over the LAN or through a
// tailcat tunnel.
//
// The path a connection arrives on decides what it may do before it has
// authenticated. Through a tunnel, reaching the server at all proves the
// client holds the pairing string, so on a device's first day an unknown
// key is enrolled the first time it opens a session. From then on the
// string is only leave to ask: while a pairing window is open, an unknown
// key is enrolled if the device approves it (Options.ApproveEnroll), and
// never outside a window. Over the LAN nothing is proven, so only an
// enrolled key gets in, apart from a pairing code that buys a restricted
// session.
//
// Once in, a session can run a command, get a terminal and with it the
// device's shell, use SFTP, forward to the device's own loopback services,
// and talk to the "tailpaw" subsystem.
package sshserver

import (
	"errors"
	"net"
	"time"

	gliderssh "github.com/tailscale/gliderssh"
	"golang.org/x/crypto/ssh"

	"tailpaw/internal/audit"
	"tailpaw/internal/clients"
	"tailpaw/internal/shellrun"
)

// TailpawSubsystem is the subsystem that speaks Tailpaw's own RPC.
const TailpawSubsystem = "tailpaw"

// Origin is the path a connection arrived on.
type Origin uint8

const (
	// OriginLAN is the listener on the device's own network interface.
	OriginLAN Origin = iota
	// OriginTunnelWAN is the tailcat server on the public relay.
	OriginTunnelWAN
	// OriginTunnelLAN is the tailcat server on the embedded relay.
	OriginTunnelLAN
)

func (o Origin) String() string {
	switch o {
	case OriginLAN:
		return "lan"
	case OriginTunnelWAN:
		return "tunnel-wan"
	case OriginTunnelLAN:
		return "tunnel-lan"
	}
	return "unknown"
}

// Tunnel reports whether the connection came through a tailcat tunnel.
func (o Origin) Tunnel() bool { return o == OriginTunnelWAN || o == OriginTunnelLAN }

// Options configure a Server.
type Options struct {
	// HostKey identifies the server to clients. Required.
	HostKey ssh.Signer
	// Clients holds the enrolled keys and the pairing state. Required.
	Clients *clients.Store
	// Audit receives one event per connection, authentication and
	// session. Nil keeps no audit trail.
	Audit *audit.Logger
	// Version is the server version string clients see. Empty means
	// "Tailpaw".
	Version string
	// DefaultShell runs the commands of ordinary SSH sessions, and is
	// the shell a session with a terminal gets. Empty means
	// shellrun.Default.
	DefaultShell shellrun.Shell
	// Tailpaw serves the "tailpaw" subsystem. Nil leaves the subsystem
	// unavailable.
	Tailpaw gliderssh.SubsystemHandler
	// PeerKey names the tunnel node a connection came through, for the
	// audit trail. Nil records no node key.
	PeerKey func(net.Conn) (nodeKey string, ok bool)
	// ApproveEnroll decides whether a key that is not enrolled may enroll
	// through a tunnel while a pairing window is open. The key reached the
	// device with the pairing string, but past the device's first day that
	// alone is not enough: the device says yes or no, as it does for a key
	// with the pairing code over the LAN. It may block while someone is
	// asked. Nil refuses every such key. A device on its first day is not
	// asked; its first key is enrolled without ceremony.
	ApproveEnroll func(req clients.EnrollRequest) bool
	// HandshakeTimeout bounds the time to complete the SSH handshake,
	// authentication included. Zero means 15 seconds.
	HandshakeTimeout time.Duration
	// MaxSessions is how many ordinary sessions may run at once, command
	// sessions and terminal sessions counted together. A session over the
	// cap ends at once with exit code 126. Zero means 4. A task on the
	// device has its own limit; this is only for classic sessions.
	MaxSessions int
	// Logf receives diagnostics, which are not the audit trail. Nil
	// discards them.
	Logf func(format string, args ...any)
}

// defaultMaxSessions is the cap on ordinary sessions when MaxSessions is
// zero. It leaves room for a shell, a command and a transfer at the same
// time without letting one client fill the device with processes.
const defaultMaxSessions = 4

// Server is the agent's SSH server. Serve it on one listener per origin.
type Server struct {
	opts    Options
	gl      *gliderssh.Server
	limiter *limiter
	// slots counts the ordinary sessions that are running; the cap is
	// checked and taken in one step, so two sessions arriving together
	// cannot both find the last slot.
	slots sessionSlots
}

// New creates a server. It listens nowhere until Serve is called.
func New(opts Options) (*Server, error) {
	if opts.HostKey == nil {
		return nil, errors.New("sshserver: HostKey is required")
	}
	if opts.Clients == nil {
		return nil, errors.New("sshserver: Clients is required")
	}
	if opts.Version == "" {
		opts.Version = "Tailpaw"
	}
	if opts.DefaultShell == "" {
		opts.DefaultShell = shellrun.Default()
	}
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = 15 * time.Second
	}
	if opts.MaxSessions <= 0 {
		opts.MaxSessions = defaultMaxSessions
	}
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	s := &Server{opts: opts, limiter: newLimiter(5, time.Minute, 5*time.Minute), slots: sessionSlots{max: opts.MaxSessions}}

	// Every subsystem goes through serveSubsystem, including unknown
	// names, which the library would otherwise refuse without a word.
	subsystems := map[string]gliderssh.SubsystemHandler{
		"sftp":    func(sess gliderssh.Session) { s.serveSubsystem(sess, "sftp") },
		"default": func(sess gliderssh.Session) { s.serveSubsystem(sess, sess.Subsystem()) },
	}
	if opts.Tailpaw != nil {
		subsystems[TailpawSubsystem] = func(sess gliderssh.Session) { s.serveSubsystem(sess, TailpawSubsystem) }
	}
	s.gl = &gliderssh.Server{
		Version:                    opts.Version,
		Handler:                    s.handleSession,
		PublicKeyHandler:           s.publicKeyAuth,
		KeyboardInteractiveHandler: s.keyboardInteractiveAuth,
		PtyCallback:                s.admitPty,
		ConnCallback:               s.connStarted,
		ConnectionFailedCallback:   s.connFailed,
		HandshakeTimeout:           opts.HandshakeTimeout,
		ChannelHandlers: map[string]gliderssh.ChannelHandler{
			"session":      gliderssh.DefaultSessionHandler,
			"direct-tcpip": s.directTCPIP,
		},
		// No request handlers: reverse forwarding, agent forwarding and
		// every other global request are refused.
		RequestHandlers:   map[string]gliderssh.RequestHandler{},
		SubsystemHandlers: subsystems,
	}
	s.gl.AddHostKey(opts.HostKey)
	return s, nil
}

// HostKey is the public half of the host key, for pairing strings.
func (s *Server) HostKey() ssh.PublicKey { return s.opts.HostKey.PublicKey() }

// ListenAndServe listens on addr and serves connections as arriving from
// origin. It returns once the listener is up, with its address.
func (s *Server) ListenAndServe(origin Origin, addr string) (net.Addr, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go s.serve(origin, ln)
	return ln.Addr(), nil
}

// Serve accepts connections on ln as arriving from origin. It blocks until
// the listener or the server is closed.
func (s *Server) Serve(origin Origin, ln net.Listener) error {
	return s.gl.Serve(&originListener{Listener: ln, origin: origin})
}

func (s *Server) serve(origin Origin, ln net.Listener) {
	if err := s.Serve(origin, ln); err != nil && !errors.Is(err, gliderssh.ErrServerClosed) {
		s.opts.Logf("sshserver: serve on %s: %v", ln.Addr(), err)
	}
}

// Close closes every listener and every connection.
func (s *Server) Close() error { return s.gl.Close() }

func (s *Server) log(e audit.Event) {
	if err := s.opts.Audit.Log(e); err != nil {
		s.opts.Logf("sshserver: audit log: %v", err)
	}
}

// originListener tags each accepted connection with where it came from.
type originListener struct {
	net.Listener
	origin Origin
}

func (l *originListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &originConn{Conn: c, origin: l.origin}, nil
}

type originConn struct {
	net.Conn
	origin Origin
}
