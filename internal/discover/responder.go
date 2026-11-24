package discover

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/ipv4"
)

// Mode says which probes an agent answers.
type Mode string

const (
	// ModeOpen answers every probe, broadcast and multicast included.
	ModeOpen Mode = "open"
	// ModeHidden answers only probes addressed to the device itself. A
	// stranger sweeping the LAN with a broadcast learns nothing, and no
	// multicast group is joined. A client that knows the address, from an
	// earlier pairing or a hint, still finds the device.
	ModeHidden Mode = "hidden"
	// ModeOff answers nothing. SSH still works for whoever knows the address.
	ModeOff Mode = "off"
)

// Identity is what the agent supplies about itself.
type Identity interface {
	// Describe returns the device as it is right now; Known and Pairing
	// are filled in by the responder.
	Describe() Device
	// PairingOpen reports whether a pairing window is open.
	PairingOpen() bool
	// Enrolled reports whether the client with this key fingerprint is enrolled.
	Enrolled(fp [32]byte) bool
}

const (
	defaultRepliesPerSecond = 25
	defaultReplyBurst       = 10
	// ownAddrsTTL is how long the responder trusts its list of the
	// machine's addresses before enumerating them again.
	ownAddrsTTL = 10 * time.Second
)

// ResponderOption configures a Responder.
type ResponderOption func(*responderOptions)

type responderOptions struct {
	logf       func(format string, args ...any)
	multicast  bool
	perSecond  float64
	burst      int
	interfaces func() ([]net.Interface, error)
}

// WithLogf routes diagnostics to logf. Nil keeps discarding them.
func WithLogf(logf func(format string, args ...any)) ResponderOption {
	return func(o *responderOptions) {
		if logf != nil {
			o.logf = logf
		}
	}
}

// WithMulticast has the responder also get probes sent to MulticastGroup, by
// joining it on every interface that is up and has an IPv4 address. It does
// nothing in ModeHidden and ModeOff. Multicast is off by default because
// Wi-Fi networks drop it more often than they pass it.
func WithMulticast() ResponderOption {
	return func(o *responderOptions) { o.multicast = true }
}

// WithRateLimit bounds replies to burst at once and then perSecond a second,
// for every prober together. The default is 25 a second in bursts of 10. A
// probe is 58 bytes and an announce up to a kilobyte, so the bound is what
// keeps a stranger from using the agent to flood someone on the LAN.
// Probes over the limit get no reply at all.
func WithRateLimit(perSecond float64, burst int) ResponderOption {
	return func(o *responderOptions) {
		o.perSecond, o.burst = perSecond, burst
	}
}

// WithInterfaces replaces net.Interfaces as the source of the interfaces
// multicast groups are joined on. Tests use it to leave the real ones alone.
func WithInterfaces(fn func() ([]net.Interface, error)) ResponderOption {
	return func(o *responderOptions) {
		if fn != nil {
			o.interfaces = fn
		}
	}
}

// Responder answers probes on the agent's behalf: each well-formed one gets
// one announce, unicast back to whoever sent it.
//
// Listen, then Serve in a goroutine. Serve returns ctx.Err() once ctx ends
// and nil once Close is called; either closes the socket, so serving again
// takes another Listen. A Responder may be served by one Serve at a time.
type Responder struct {
	id      Identity
	mode    Mode
	opts    responderOptions
	limiter *rateLimiter
	drops   dropCounter
	own     ownAddrs

	mu      sync.Mutex
	pkt     *dstConn
	serving *dstConn // the socket a running Serve is on
}

// NewResponder creates a responder for id, which must not be nil.
func NewResponder(id Identity, mode Mode, opts ...ResponderOption) (*Responder, error) {
	if id == nil {
		return nil, errors.New("discover: Identity is required")
	}
	switch mode {
	case ModeOpen, ModeHidden, ModeOff:
	default:
		return nil, fmt.Errorf("discover: unknown mode %q", mode)
	}
	o := responderOptions{perSecond: defaultRepliesPerSecond, burst: defaultReplyBurst}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if !(o.perSecond > 0) || math.IsInf(o.perSecond, 0) {
		return nil, fmt.Errorf("discover: rate limit of %v replies a second", o.perSecond)
	}
	if o.burst < 1 {
		return nil, fmt.Errorf("discover: rate limit burst of %d", o.burst)
	}
	if o.logf == nil {
		o.logf = func(string, ...any) {}
	}
	if o.interfaces == nil {
		o.interfaces = net.Interfaces
	}
	return &Responder{
		id:      id,
		mode:    mode,
		opts:    o,
		limiter: newRateLimiter(o.perSecond, o.burst, time.Now),
		own:     ownAddrs{now: time.Now},
	}, nil
}

// Listen binds addr, a "host:port" such as ":47474"; empty means that. A
// second Listen without a Close in between is an error.
//
// The agent binds the wildcard address, and should: Linux delivers a
// broadcast or a multicast only to a socket bound to it, not to one bound to
// a single address of the machine.
func (r *Responder) Listen(addr string) error {
	if addr == "" {
		addr = fmt.Sprintf(":%d", DefaultPort)
	}
	ua, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return fmt.Errorf("discover: listening on %s: %w", addr, err)
	}
	conn, err := net.ListenUDP("udp4", ua)
	if err != nil {
		return fmt.Errorf("discover: listening on %s: %w", addr, err)
	}
	pkt := newDstConn(conn)
	if r.mode == ModeHidden {
		if !pkt.knowsDst() {
			r.opts.logf("discover: this system does not report where a datagram was sent to, so hidden mode answers every probe")
		}
		r.own.refresh()
	}
	if r.opts.multicast && r.mode == ModeOpen {
		r.joinMulticast(conn)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pkt != nil {
		conn.Close()
		return errors.New("discover: already listening; Close first")
	}
	r.pkt = pkt
	return nil
}

// Addr is the address listened on: nil before Listen and once the socket is
// closed. It tells the port when Listen was given a zero one.
func (r *Responder) Addr() net.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pkt == nil {
		return nil
	}
	return r.pkt.localAddr()
}

// joinMulticast joins MulticastGroup on every interface that is up and has
// an IPv4 address. An interface that refuses is logged and left alone.
func (r *Responder) joinMulticast(conn *net.UDPConn) {
	ifs, err := r.opts.interfaces()
	if err != nil {
		r.opts.logf("discover: joining %s: listing interfaces: %v", MulticastGroup, err)
		return
	}
	pc := ipv4.NewPacketConn(conn)
	group := &net.UDPAddr{IP: net.IP(multicastGroup.AsSlice())}
	for i := range ifs {
		ifi := &ifs[i]
		if ifi.Flags&net.FlagUp == 0 || !hasIPv4(ifi) {
			continue
		}
		if err := pc.JoinGroup(ifi, group); err != nil {
			r.opts.logf("discover: joining %s on %s: %v", MulticastGroup, ifi.Name, err)
		}
	}
}

func hasIPv4(ifi *net.Interface) bool {
	addrs, err := ifi.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
			return true
		}
	}
	return false
}

// Serve answers probes until ctx ends or Close is called. It returns
// ctx.Err() in the first case and nil in the second.
func (r *Responder) Serve(ctx context.Context) error {
	r.mu.Lock()
	pkt := r.pkt
	if pkt == nil {
		r.mu.Unlock()
		return errors.New("discover: Serve before Listen")
	}
	if r.serving == pkt {
		r.mu.Unlock()
		return errors.New("discover: already serving")
	}
	r.serving = pkt
	r.mu.Unlock()
	// Closing ends a Serve, and a Listen after that brings a new socket
	// that may be served while this loop is still on its way out.
	defer func() {
		r.mu.Lock()
		if r.serving == pkt {
			r.serving = nil
		}
		r.mu.Unlock()
	}()

	// Only this socket: by the time the ctx ends it may have been replaced.
	stop := context.AfterFunc(ctx, func() { _ = pkt.close() })
	defer stop()

	buf := make([]byte, readBuf)
	// A read that fails with the socket still open is rare and transient,
	// so wait a little before the next one; should it persist, this keeps
	// both the retries and the log lines rare.
	backoff := 10 * time.Millisecond
	for {
		n, src, dst, err := pkt.readFrom(buf)
		if err == nil {
			r.handle(buf[:n], src, dst, pkt)
			backoff = 10 * time.Millisecond
			continue
		}
		if ctx.Err() != nil {
			r.forget(pkt)
			return ctx.Err()
		}
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		r.opts.logf("discover: reading probes: %v", err)
		if !sleepFor(ctx, backoff) {
			r.forget(pkt)
			return ctx.Err()
		}
		backoff = min(2*backoff, time.Second)
	}
}

// Close closes the socket, which also ends Serve. It is harmless to call
// more than once.
func (r *Responder) Close() error { return r.closeConn() }

func (r *Responder) closeConn() error {
	r.mu.Lock()
	pkt := r.pkt
	r.pkt = nil
	r.mu.Unlock()
	if pkt == nil {
		return nil
	}
	return pkt.close()
}

// forget drops pkt, which is closed or closing.
func (r *Responder) forget(pkt *dstConn) {
	r.mu.Lock()
	if r.pkt == pkt {
		r.pkt = nil
	}
	r.mu.Unlock()
}

// handle decides about one datagram and answers it.
func (r *Responder) handle(buf []byte, src *net.UDPAddr, dst netip.Addr, pkt *dstConn) {
	probe, err := ParseProbe(buf)
	if err != nil {
		// Only a packet with the magic is worth a line: it comes from a
		// Tailpaw that speaks another version. Anything else is noise on
		// the port.
		if bytes.HasPrefix(buf, []byte(magic)) {
			r.dropped("discover: ignoring probe from %s: %v", src, err)
		}
		return
	}
	if r.mode == ModeOff {
		return
	}
	if r.mode == ModeHidden && !r.toUnicast(dst) {
		r.dropped("discover: not answering probe from %s: it was sent to %s, not to this device", src, dst)
		return
	}
	if !r.limiter.allow() {
		r.dropped("discover: not answering probe from %s: over the reply rate", src)
		return
	}
	dev := r.id.Describe()
	dev.Known = r.id.Enrolled(probe.KeyFP)
	dev.Pairing = r.id.PairingOpen()
	reply, err := MarshalAnnounce(Announce{Nonce: probe.Nonce, Device: fitName(dev)})
	if err != nil {
		// Nothing a prober did: the agent's own description is unusable,
		// and it will be for every probe, so this one is not throttled.
		r.opts.logf("discover: not answering %s: %v", src, err)
		return
	}
	if _, err := pkt.writeTo(reply, src); err != nil {
		r.opts.logf("discover: answering %s: %v", src, err)
	}
}

// toUnicast reports whether dst, the address a probe was sent to, is one of
// this machine's own addresses, as opposed to a broadcast address or a
// multicast group.
func (r *Responder) toUnicast(dst netip.Addr) bool {
	if !dst.IsValid() {
		// This system does not say where a datagram was sent to, so a
		// unicast probe cannot be told from the rest; answering everything
		// is what is left of hidden mode here.
		return true
	}
	if dst.IsMulticast() || dst == limitedBroadcast || dst.IsUnspecified() {
		return false
	}
	own, broadcast := r.own.kind(dst)
	if broadcast {
		return false
	}
	// Any other loopback destination is this machine's. All of 127.0.0.0/8
	// is local wherever Tailpaw runs, and an address in it that no
	// interface lists, such as the 127.0.1.1 a Debian hostname resolves
	// to, is as much the device's own as 127.0.0.1.
	return own || dst.IsLoopback()
}

// dropped logs a probe that got no reply. Whoever sends probes decides how
// many lines that would be, so the first is logged at once and then at most
// one summary a second.
func (r *Responder) dropped(format string, args ...any) {
	r.drops.logf(r.opts.logf, time.Now(), format, args...)
}

type dropCounter struct {
	suppressed int
	until      time.Time
}

// logf is called from Serve's loop only.
func (d *dropCounter) logf(logf func(string, ...any), now time.Time, format string, args ...any) {
	if now.Before(d.until) {
		d.suppressed++
		return
	}
	if d.suppressed > 0 {
		logf("discover: and %d more probes before that got no reply", d.suppressed)
		d.suppressed = 0
	}
	logf(format, args...)
	d.until = now.Add(time.Second)
}

// ownAddrs is this machine's IPv4 addresses, and with them the broadcast
// address of each network it is in. Enumerating them is a system call that
// is slow on Windows, so the list is kept for a while; an address the
// machine gained in the meantime is not recognized as its own until then.
type ownAddrs struct {
	mu    sync.Mutex
	now   func() time.Time
	at    time.Time
	addrs map[netip.Addr]struct{}
	nets  map[netip.Addr]struct{} // broadcast addresses of the networks the addresses are in
}

// kind reports whether a is one of the machine's addresses, and whether it
// is the broadcast address of one of its networks.
func (o *ownAddrs) kind(a netip.Addr) (own, broadcast bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.now().Sub(o.at) >= ownAddrsTTL {
		o.refreshLocked()
	}
	_, own = o.addrs[a]
	_, broadcast = o.nets[a]
	return own, broadcast
}

func (o *ownAddrs) refresh() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refreshLocked()
}

func (o *ownAddrs) refreshLocked() {
	o.at = o.now()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return // keep the previous lists, such as they are
	}
	set := make(map[netip.Addr]struct{}, len(addrs))
	nets := map[netip.Addr]struct{}{}
	for _, alt := range addrs {
		var ip net.IP
		var mask net.IPMask
		switch v := alt.(type) {
		case *net.IPNet:
			ip, mask = v.IP, v.Mask
		case *net.IPAddr:
			ip = v.IP
		default:
			continue
		}
		if ip = ip.To4(); ip == nil {
			continue
		}
		a, _ := netip.AddrFromSlice(ip)
		set[a] = struct{}{}
		if ones, _ := mask.Size(); ones > 0 && ones < 32 {
			nets[broadcastAddr(a, ones)] = struct{}{}
		}
	}
	o.addrs, o.nets = set, nets
}

func sleepFor(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
