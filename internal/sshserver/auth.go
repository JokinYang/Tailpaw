package sshserver

import (
	"errors"
	"net"
	"time"
	"unicode/utf8"

	gliderssh "github.com/tailscale/gliderssh"
	gossh "golang.org/x/crypto/ssh"

	"tailpaw/internal/audit"
	"tailpaw/internal/clients"
)

// AccessLevel is what a connection proved when it authenticated.
type AccessLevel int

const (
	// AccessNone is a connection that has not authenticated.
	AccessNone AccessLevel = iota
	// AccessFull is an enrolled public key.
	AccessFull
	// AccessPairingCode is the pairing code, which reaches the tailpaw
	// subsystem to enroll a key, and nothing else.
	AccessPairingCode
)

// authLevel aliases AccessLevel inside the package.
type authLevel = AccessLevel

const (
	authNone       = AccessNone
	authFull       = AccessFull
	authRestricted = AccessPairingCode
)

// Access describes an authenticated connection, for subsystem handlers.
type Access struct {
	Level  AccessLevel
	Client string // the enrolled client's name; empty unless Level is AccessFull
	Origin Origin
	User   string // the account name the client asked for
	// Remote is the address the connection came from: a LAN address, or
	// a tunnel address for a connection through a tunnel.
	Remote string
	// Peer is the tunnel node key the connection came through, for one
	// that came through a tunnel.
	Peer string
}

// EnrollAllowed reports whether this connection may enroll a key: only one
// that authenticated with a pairing code may.
func (a Access) EnrollAllowed() bool { return a.Level == AccessPairingCode }

// SessionAccess reports what the connection behind a session proved.
func SessionAccess(ctx gliderssh.Context) Access {
	src := sourceOf(ctx)
	a := Access{Origin: src.Origin, Remote: src.Remote, Peer: src.Peer, User: ctx.User()}
	ctx.Lock()
	defer ctx.Unlock()
	if lvl, _ := ctx.Value(ctxKeyAuth).(authLevel); lvl != authNone {
		a.Level = lvl
		if lvl == authFull {
			a.Client, _ = ctx.Value(ctxKeyName).(string)
		}
	}
	return a
}

// CommandEvent is the audit event of a program which a session started on
// the device some other way than as an exec of its own: through the
// tailpaw subsystem, which is how tasks are started. It says what ran the
// way the record of an exec session does, so that every command has a
// line that starts with "exec". For one that started, task is the id of
// the task it became, and what became of it is in the device's task
// records; for one that did not, err says why.
func CommandEvent(sess gliderssh.Session, command string, terminal bool, task string, err error) audit.Event {
	detail := "exec " + truncate(command, maxAuditedCommand)
	if terminal {
		detail = "shell (pty)" // the user's shell and nothing else, as a session's is recorded
		if command != "" {
			detail = "exec " + truncate(command, maxAuditedCommand) + " (pty)"
		}
	}
	ev := audit.Event{Type: "task", Outcome: "ok", Task: task, Detail: detail}
	if err != nil {
		ev.Outcome, ev.Task, ev.Detail = "failed", "", ev.Detail+": "+err.Error()
	}
	a := SessionAccess(sess.Context())
	ev.Origin, ev.Remote, ev.Peer, ev.User, ev.Client = a.Origin.String(), a.Remote, a.Peer, sess.User(), a.Client
	return ev
}

var errDenied = errors.New("permission denied")

// authFailureDelay slows guessing. It only holds up the connection that
// failed.
const authFailureDelay = 500 * time.Millisecond

// Keys for the per-connection state the callbacks leave for later ones.
var (
	ctxKeyOrigin  = &struct{ name string }{"origin"}
	ctxKeyPeer    = &struct{ name string }{"peer"}
	ctxKeyAuth    = &struct{ name string }{"auth"}
	ctxKeyName    = &struct{ name string }{"client-name"}
	ctxKeyPending = &struct{ name string }{"pending-key"}
	ctxKeyCounted = &struct{ name string }{"failure-counted"}
	ctxKeyAudited = &struct{ name string }{"auth-audited"}
)

// source is where a connection came from.
type source struct {
	Origin Origin
	Remote string
	Peer   string // the tunnel node key, for a tunnel connection
}

func originOf(ctx gliderssh.Context) Origin {
	if o, ok := ctx.Value(ctxKeyOrigin).(Origin); ok {
		return o
	}
	return OriginLAN
}

func sourceOf(ctx gliderssh.Context) source {
	src := source{Origin: originOf(ctx)}
	if addr := ctx.RemoteAddr(); addr != nil {
		src.Remote = addr.String()
	}
	if peer, ok := ctx.Value(ctxKeyPeer).(string); ok {
		src.Peer = peer
	}
	return src
}

// throttleKey names who a failed authentication is charged to: the LAN
// address the connection came from, or all tunnel connections together.
func throttleKey(origin Origin, remote net.Addr) string {
	if origin.Tunnel() {
		return "tunnel"
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		host = remote.String()
	}
	return "lan:" + host
}

// connStarted runs before the handshake. It records where the connection
// came from and drops it at once when its source is throttled.
func (s *Server) connStarted(ctx gliderssh.Context, conn net.Conn) net.Conn {
	origin := OriginLAN
	if oc, ok := conn.(*originConn); ok {
		origin = oc.origin
		conn = oc.Conn
	}
	ev := audit.Event{Type: "connect", Origin: origin.String(), Remote: conn.RemoteAddr().String()}
	// A tunnel connection says which node it came from, and that is all
	// it says about who sent it: the node key goes to the record.
	if s.opts.PeerKey != nil {
		if peer, ok := s.opts.PeerKey(conn); ok {
			ctx.SetValue(ctxKeyPeer, peer)
			ev.Peer = peer
		}
	}
	ctx.SetValue(ctxKeyOrigin, origin)
	if s.limiter.blocked(throttleKey(origin, conn.RemoteAddr())) {
		ev.Outcome, ev.Detail = "denied", "too many failed authentications"
		s.log(ev)
		return nil // the caller closes the connection
	}
	ev.Outcome = "ok"
	s.log(ev)
	return conn
}

// connFailed records a handshake that did not complete. Failures are
// counted in the auth callbacks, once per connection; this is only the
// record.
func (s *Server) connFailed(conn net.Conn, err error) {
	var authErr gossh.ServerAuthError
	// A connection that failed its handshake is closed by the time this
	// runs, and one that came through a tunnel then no longer knows its
	// address: the nil would take the whole agent down, at any stranger's
	// request.
	var remote net.Addr
	if conn != nil {
		remote = conn.RemoteAddr()
	}
	ev := audit.Event{Type: "auth", Outcome: "failed"}
	if remote != nil {
		ev.Remote = remote.String()
	}
	if errors.As(err, &authErr) {
		ev.Detail = "authentication failed"
	} else {
		ev.Detail = "handshake: " + err.Error()
	}
	s.log(ev)
}

// The callback also runs when a client merely asks whether a key would be
// acceptable, before signing anything, so nothing may be enrolled here: an
// unknown key is admitted provisionally and enrolled only when it goes on
// to open a session, which it can only do with a verified signature.
func (s *Server) publicKeyAuth(ctx gliderssh.Context, key gliderssh.PublicKey) error {
	if c, ok := s.opts.Clients.Lookup(key); ok {
		ctx.Lock()
		s.markFullLocked(ctx, c)
		ctx.Unlock()
		return nil
	}
	src := sourceOf(ctx)
	if src.Origin.Tunnel() && s.opts.Clients.EnrollmentOpen() {
		ctx.SetValue(ctxKeyPending, key)
		return nil
	}
	s.authDenied(ctx, "publickey "+gossh.FingerprintSHA256(key)+": not enrolled")
	return errDenied
}

// keyboardInteractiveAuth checks the pairing code. The method is offered to
// every connection, but it only counts for one from the LAN, while a
// pairing window is open.
func (s *Server) keyboardInteractiveAuth(ctx gliderssh.Context, challenger gossh.KeyboardInteractiveChallenge) bool {
	src := sourceOf(ctx)
	if src.Origin != OriginLAN || !s.opts.Clients.PairingWindowOpen() {
		s.authDenied(ctx, "pairing code: no pairing window is open for LAN connections")
		return false
	}
	answers, err := challenger(ctx.User(), "Pair this client with the device. The code is shown by `tailpaw agent pair` on it.",
		[]string{"Pairing code: "}, []bool{false})
	if err != nil || len(answers) != 1 || !s.opts.Clients.CheckPairingCode(string(answers[0])) {
		s.authDenied(ctx, "pairing code: wrong or expired")
		return false
	}
	ctx.SetValue(ctxKeyAuth, authRestricted)
	s.log(audit.Event{Type: "auth", Outcome: "ok", Origin: src.Origin.String(), Remote: src.Remote, User: ctx.User(), Detail: "pairing code"})
	return true
}

// authDenied records a refused authentication. Each connection is charged
// once, however many keys it tried: a client with several keys in its
// agent is not a brute-force attempt. The connection's handshake is also
// held up a little, to slow guessing.
func (s *Server) authDenied(ctx gliderssh.Context, reason string) {
	src := sourceOf(ctx)
	s.log(audit.Event{Type: "auth", Outcome: "denied", Origin: src.Origin.String(), Remote: src.Remote, User: ctx.User(), Detail: reason})
	ctx.Lock()
	counted, _ := ctx.Value(ctxKeyCounted).(bool)
	if !counted {
		ctx.SetValue(ctxKeyCounted, true)
	}
	ctx.Unlock()
	if !counted {
		s.limiter.fail(throttleKey(src.Origin, ctx.RemoteAddr()))
	}
	time.Sleep(authFailureDelay)
}

// markFullLocked records a successful key authentication. The context's
// lock must be held.
func (s *Server) markFullLocked(ctx gliderssh.Context, c clients.Client) {
	ctx.SetValue(ctxKeyAuth, authFull)
	ctx.SetValue(ctxKeyName, c.Name)
	s.limiter.reset(throttleKey(originOf(ctx), ctx.RemoteAddr()))
	if _, done := ctx.Value(ctxKeyAudited).(bool); !done {
		ctx.SetValue(ctxKeyAudited, true)
		s.log(audit.Event{Type: "auth", Outcome: "ok", Origin: originOf(ctx).String(),
			Remote: ctx.RemoteAddr().String(), User: ctx.User(), Client: c.Name, Key: c.Fingerprint, Detail: "publickey"})
	}
}

// resolve returns what the connection has proved, and by whom. It is called
// when the connection first asks for something, a session or a forward.
// That is the moment a provisionally admitted key is enrolled.
func (s *Server) resolve(ctx gliderssh.Context) (authLevel, string) {
	ctx.Lock()
	defer ctx.Unlock()
	if lvl, _ := ctx.Value(ctxKeyAuth).(authLevel); lvl != authNone {
		name, _ := ctx.Value(ctxKeyName).(string)
		return lvl, name
	}
	key, _ := ctx.Value(ctxKeyPending).(gossh.PublicKey)
	if key == nil {
		return authNone, ""
	}
	if c, ok := s.opts.Clients.Lookup(key); ok {
		s.markFullLocked(ctx, c)
		return authFull, c.Name
	}
	firstDay := s.opts.Clients.Unpaired()
	if !s.opts.Clients.EnrollmentOpen() {
		return authNone, ""
	}
	if !firstDay {
		// Past the device's first day, the pairing string alone is no
		// longer enough: whoever holds it asks, and the device says yes
		// or no, as it does for a key with the pairing code over the LAN.
		// Without that, every open pairing window would be a way back in
		// for a client that was revoked, since it keeps the string.
		req := clients.EnrollRequest{Name: ctx.User(), Fingerprint: gossh.FingerprintSHA256(key), PublicKey: key}
		if addr := ctx.RemoteAddr(); addr != nil {
			req.Remote = addr.String()
		}
		if s.opts.ApproveEnroll == nil || !s.opts.ApproveEnroll(req) {
			s.log(audit.Event{Type: "enroll", Outcome: "denied", Origin: originOf(ctx).String(),
				Remote: req.Remote, User: ctx.User(), Key: req.Fingerprint, Detail: "not approved on the device"})
			return authNone, ""
		}
	}
	c, err := s.opts.Clients.Add(key, ctx.User(), "tunnel")
	if err != nil {
		// The account name the client asked for may not make a valid
		// name; a derived one is still better than turning the client away.
		c, err = s.opts.Clients.Add(key, "", "tunnel")
	}
	if err != nil {
		s.opts.Logf("sshserver: enrolling %s: %v", gossh.FingerprintSHA256(key), err)
		return authNone, ""
	}
	s.markFullLocked(ctx, c)
	s.log(audit.Event{Type: "enroll", Outcome: "ok", Origin: originOf(ctx).String(),
		Remote: ctx.RemoteAddr().String(), User: ctx.User(), Client: c.Name, Key: c.Fingerprint})
	return authFull, c.Name
}

// mayGetFull reports whether the connection is, or is going to be,
// authenticated with an enrolled key, without enrolling anything. It is for
// decisions that have to be made before the connection opens a session,
// which is when resolve does the enrolling; a connection that asks for a
// terminal and then never opens a session must not leave a key behind.
//
// A key admitted provisionally counts: it is there because it came through
// the tunnel while enrollment was open, which is exactly what resolve will
// accept from it. Whether that is still true when the session comes is
// resolve's to say, and handleSession asks it before running anything.
func mayGetFull(ctx gliderssh.Context) bool {
	ctx.Lock()
	defer ctx.Unlock()
	if lvl, _ := ctx.Value(ctxKeyAuth).(authLevel); lvl != authNone {
		return lvl == authFull
	}
	key, ok := ctx.Value(ctxKeyPending).(gossh.PublicKey)
	return ok && key != nil
}

// truncate shortens s to at most n bytes without cutting a character.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := s[:n]
	for len(cut) > 0 && !utf8.RuneStart(s[len(cut)]) {
		cut = cut[:len(cut)-1]
	}
	return cut + "…"
}
