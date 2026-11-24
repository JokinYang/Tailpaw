package sshserver

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	gliderssh "github.com/tailscale/gliderssh"
	gossh "golang.org/x/crypto/ssh"

	"tailpaw/internal/audit"
)

// forwardRequest is the payload of a direct-tcpip channel, as in RFC 4254
// section 5.2.
type forwardRequest struct {
	DestAddr   string
	DestPort   uint32
	OriginAddr string
	OriginPort uint32
}

// directTCPIP forwards a channel to a service on this device, as
// "ssh -L" and "ssh -D" need. Only the device's own loopback services are
// reachable: forwarding is a way to use what the device already serves,
// not a route into its network.
func (s *Server) directTCPIP(_ *gliderssh.Server, _ *gossh.ServerConn, newChan gossh.NewChannel, ctx gliderssh.Context) {
	var req forwardRequest
	if err := gossh.Unmarshal(newChan.ExtraData(), &req); err != nil {
		newChan.Reject(gossh.ConnectionFailed, "tailpaw: malformed forward request")
		return
	}
	src := sourceOf(ctx)
	lvl, client := s.resolve(ctx)
	target := net.JoinHostPort(req.DestAddr, strconv.FormatUint(uint64(req.DestPort), 10))
	ev := audit.Event{Type: "forward", Origin: src.Origin.String(), Remote: src.Remote, User: ctx.User(), Client: client}
	refuse := func(outcome, detail, message string) {
		ev.Outcome, ev.Detail = outcome, target+": "+detail
		s.log(ev)
		newChan.Reject(gossh.Prohibited, message)
	}
	switch {
	case lvl != authFull:
		refuse("denied", "requires an enrolled key", "tailpaw: port forwarding requires an enrolled key")
		return
	case req.DestPort == 0 || !isLoopbackTarget(req.DestAddr):
		refuse("denied", "not a loopback address", "tailpaw: only this device's own loopback services can be forwarded to")
		return
	}
	dconn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", target)
	if err != nil {
		refuse("failed", err.Error(), "tailpaw: "+err.Error())
		return
	}
	ch, reqs, err := newChan.Accept()
	if err != nil {
		dconn.Close()
		return
	}
	go gossh.DiscardRequests(reqs)
	ev.Outcome = "ok"
	s.log(ev)
	pipe(ctx, ch, dconn)
}

// isLoopbackTarget reports whether host names this device itself, by IP
// address or as "localhost". Names are not resolved: a forward must not
// depend on DNS, on either side.
func isLoopbackTarget(host string) bool {
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// pipe copies both ways until both directions finish or ctx ends. When one
// direction finishes, the destination gets EOF rather than a close, so a
// protocol that answers after seeing end-of-request still works.
func pipe(ctx context.Context, a, b io.ReadWriteCloser) {
	defer a.Close()
	defer b.Close()
	type closeWriter interface{ CloseWrite() error }
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(a, b) //nolint:errcheck
		if cw, ok := a.(closeWriter); ok {
			cw.CloseWrite() //nolint:errcheck
		}
	}()
	go func() {
		defer wg.Done()
		io.Copy(b, a) //nolint:errcheck
		if cw, ok := b.(closeWriter); ok {
			cw.CloseWrite() //nolint:errcheck
		}
	}()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		a.Close() //nolint:errcheck
		b.Close() //nolint:errcheck
		<-done
	}
}
