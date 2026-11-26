package discover

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"golang.org/x/net/ipv4"
)

// How a prober reached a device; the values of Result.Via.
const (
	ViaUnicast   = "unicast"   // loopback or a hint
	ViaBroadcast = "broadcast" // a subnet's broadcast address, or 255.255.255.255
	ViaMulticast = "multicast" // MulticastGroup
)

const (
	defaultTimeout = 1500 * time.Millisecond
	loopback       = "127.0.0.1"
)

// Prober looks for agents: it sends a probe from every IPv4 address the
// machine has and collects the announces for a while. The zero value probes
// DefaultPort by broadcast, on every interface, and on loopback.
type Prober struct {
	// Port is the port the agents answer on. Zero means DefaultPort.
	Port int
	// Timeout is how long announces are collected, counted from each
	// socket's send. Zero means 1500 milliseconds.
	Timeout time.Duration
	// Multicast also sends to MulticastGroup, from every interface.
	Multicast bool
	// Hints are extra destinations, each "host" or "host:port"; a host on
	// its own is probed on Port. An address the device had last time and a
	// host name both belong here. Every socket sends each of them. A name
	// goes through the system resolver, so "<hostname>.local" works
	// wherever that resolves it.
	Hints []string
	// Logf receives diagnostics. Nil discards them.
	Logf func(format string, args ...any)
	// Interfaces lists the interfaces to probe from; the prober binds one
	// socket per IPv4 address of each. Nil means net.Interfaces. Tests use
	// it to leave the real ones alone.
	Interfaces func() ([]net.Interface, error)
}

// Result is one device as reached through one of its addresses. An agent on
// this machine is reported twice, once from its loopback address and once
// from its LAN address.
type Result struct {
	Device Device `json:"device"`
	// Source is where the device is. For a probe sent to one address it is
	// that address, wherever the announce came from; for a broadcast or a
	// multicast, the address the announce came from.
	Source netip.AddrPort `json:"source"`
	// Via says how the device was reached. When several probes reached it,
	// it is that of the first announce.
	Via string `json:"via,omitempty"`
	// RTT is the fastest round trip of the probes that reached it, in
	// nanoseconds: from the first probe, so that one that reached the
	// device only when asked again counts as the slow answer it was.
	RTT time.Duration `json:"rtt_ns"`
}

// Probe sends the probes and collects announces for Timeout. Only announces
// that echo a nonce of one of this call's probes count. Half way through
// that time, what nobody has answered is asked once more: a probe is one
// datagram, and one datagram does get lost (see askAgain). The results are
// sorted by device and address. When ctx ends first, Probe returns ctx.Err().
func (p *Prober) Probe(ctx context.Context, keyFP [32]byte) ([]Result, error) {
	port := p.Port
	if port == 0 {
		port = DefaultPort
	}
	if port < 1 || port > math.MaxUint16 {
		return nil, fmt.Errorf("discover: port %d", port)
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	logf := p.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	interfaces := p.Interfaces
	if interfaces == nil {
		interfaces = net.Interfaces
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	run := &probeRun{timeout: timeout, nonces: newNonces(), logf: logf, results: map[resultKey]*Result{}}

	// Enumerating addresses and resolving hints are both slow somewhere,
	// and independent.
	type listing struct {
		ifs []net.Interface
		err error
	}
	listed := make(chan listing, 1)
	go func() {
		ifs, err := interfaces()
		listed <- listing{ifs, err}
	}()
	hints := resolveHints(ctx, p.Hints, port, timeout, logf)
	l := <-listed
	if l.err != nil {
		return nil, fmt.Errorf("discover: listing interfaces: %w", l.err)
	}

	socks, err := openSockets(l.ifs, logf)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() {
		for _, s := range socks {
			s.conn.Close()
		}
	})
	defer stop()

	// Where every socket sends is worked out before any of them starts.
	// Working out a socket's destinations may add to the round's nonces,
	// and a socket that has started reads them as announces come back.
	for _, s := range socks {
		s.dests = s.destinations(port, p.Multicast, hints, run.nonces)
	}

	var wg sync.WaitGroup
	for _, s := range socks {
		wg.Add(1)
		go func(s *probeSock) {
			defer wg.Done()
			defer s.conn.Close()
			s.send(ctx, keyFP, logf)
			s.collect(ctx, run, keyFP, logf)
		}(s)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return run.sorted(), nil
}

// probeDest is one place a socket sends a probe to.
type probeDest struct {
	addr  netip.AddrPort
	via   string
	nonce [16]byte
}

// probeSock is one sending socket. A socket bound to one of the machine's
// addresses reaches that address's broadcast domain, and its replies come
// back to it; loopback is one too, which is what finds agents on this same
// machine.
type probeSock struct {
	conn      *net.UDPConn
	ifi       *net.Interface // nil for loopback when no interface claims it
	local     netip.Addr
	prefix    int  // bits of local's network
	broadcast bool // the interface supports broadcast
	sent      time.Time
	dests     []probeDest
	// mc sends the multicast probes through ifi; nil when there are none.
	mc *ipv4.PacketConn
	// answered holds the nonces of the probes of this socket that have been
	// answered so far, and failed the places it could not send to at all,
	// which asking again would not change. Only this socket's goroutine
	// touches them.
	answered map[[16]byte]bool
	failed   map[netip.AddrPort]bool
}

// nonces holds this round's probe nonces. Every place a probe is sent to
// one address at a time has a nonce of its own, and so has each way of
// reaching every device at once, and an announce echoes the nonce of the
// probe that caused it. That tells a reply to one probe from a reply to
// another sent at the same moment; and for a probe sent to one address,
// it says which address was answered, which is not always where the reply
// came from.
//
// The maps are written while the sockets' destinations are worked out and
// not after: from then on every socket's goroutine reads them. (Written to
// while one reads: the race detector found it, and a Go map does not
// survive it.)
type nonces struct {
	byVia   map[string][16]byte
	byDest  map[netip.AddrPort][16]byte
	byNonce map[[16]byte]aim
}

// aim is what a probe was sent to: how, and for one sent to one address,
// where.
type aim struct {
	via  string
	dest netip.AddrPort // set for ViaUnicast
}

func newNonces() nonces {
	n := nonces{byVia: map[string][16]byte{}, byDest: map[netip.AddrPort][16]byte{}, byNonce: map[[16]byte]aim{}}
	for _, via := range []string{ViaBroadcast, ViaMulticast} {
		nonce := NewNonce()
		n.byVia[via] = nonce
		n.byNonce[nonce] = aim{via: via}
	}
	return n
}

// forDest is the nonce of the probe sent to ap by way of via.
func (n nonces) forDest(ap netip.AddrPort, via string) [16]byte {
	if via != ViaUnicast {
		return n.byVia[via]
	}
	if nonce, ok := n.byDest[ap]; ok {
		return nonce
	}
	nonce := NewNonce()
	n.byDest[ap], n.byNonce[nonce] = nonce, aim{via: via, dest: ap}
	return nonce
}

// resolveHints turns hints into addresses. A hint that cannot be resolved is
// logged and skipped. Names are resolved in parallel, all within budget:
// a name nobody answers for must not hold up the probes.
func resolveHints(ctx context.Context, hints []string, port int, budget time.Duration, logf func(string, ...any)) []netip.AddrPort {
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	type target struct {
		host string
		port int
	}
	var targets []target
	for _, h := range hints {
		host, hport := h, port
		if hostPort, ps, err := net.SplitHostPort(h); err == nil {
			host = hostPort
			if hport, err = strconv.Atoi(ps); err != nil || hport < 1 || hport > math.MaxUint16 {
				logf("discover: hint %q: bad port; skipped", h)
				continue
			}
		}
		if host == "" {
			logf("discover: hint %q: no host; skipped", h)
			continue
		}
		targets = append(targets, target{host, hport})
	}

	var mu sync.Mutex
	var out []netip.AddrPort
	var wg sync.WaitGroup
	for _, t := range targets {
		wg.Add(1)
		go func(t target) {
			defer wg.Done()
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", t.host)
			if err != nil {
				logf("discover: hint %q: %v; skipped", t.host, err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for _, ip := range ips {
				if a, ok := netip.AddrFromSlice(ip.To4()); ok {
					ap := netip.AddrPortFrom(a, uint16(t.port))
					if !slices.Contains(out, ap) {
						out = append(out, ap)
					}
				}
			}
		}(t)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return lessAddrPort(out[i], out[j]) })
	return out
}

// unmap drops the IPv4-mapped form, in case the net package hands one out.
func unmap(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func lessAddrPort(a, b netip.AddrPort) bool {
	if a.Addr() != b.Addr() {
		return a.Addr().Less(b.Addr())
	}
	return a.Port() < b.Port()
}

// LoopbackOnly lists this machine's loopback interfaces and nothing else:
// the Interfaces of a Prober that is to leave the real ones alone, as the
// prober of a test is. A probe from a real interface is a broadcast on that
// network, and on Windows a socket bound to one of its addresses brings up
// the firewall's prompt for whoever runs the test (and a rule left behind
// for whoever answers it). The loopback socket is opened either way; what
// this changes is that no other is.
func LoopbackOnly() ([]net.Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var lo []net.Interface
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagLoopback != 0 {
			lo = append(lo, ifi)
		}
	}
	return lo, nil
}

// openSockets binds a socket to every IPv4 address of every interface that is
// up, and to loopback. An address that cannot be bound is logged and skipped:
// virtual adapters of VPNs refuse often enough. Without loopback there is
// nothing left to probe with, so that is an error.
func openSockets(ifs []net.Interface, logf func(string, ...any)) ([]*probeSock, error) {
	var socks []*probeSock
	seen := map[netip.Addr]bool{}
	var loIfi *net.Interface
	for i := range ifs {
		ifi := &ifs[i]
		if ifi.Flags&net.FlagUp == 0 {
			continue
		}
		if ifi.Flags&net.FlagLoopback != 0 {
			// No broadcast on loopback; its socket is opened below.
			if loIfi == nil {
				loIfi = ifi
			}
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			logf("discover: %s: listing addresses: %v; skipped", ifi.Name, err)
			continue
		}
		for _, alt := range addrs {
			ipn, ok := alt.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipn.IP.To4()
			if ip == nil || ip.IsLoopback() {
				continue
			}
			a, _ := netip.AddrFromSlice(ip)
			if seen[a] {
				continue
			}
			seen[a] = true
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
			if err == nil {
				if err = setBroadcast(conn); err != nil {
					conn.Close()
				}
			}
			if err != nil {
				logf("discover: %s: binding %s: %v; skipped", ifi.Name, a, err)
				continue
			}
			ones, _ := ipn.Mask.Size()
			socks = append(socks, &probeSock{
				conn:      conn,
				ifi:       ifi,
				local:     a,
				prefix:    ones,
				broadcast: ifi.Flags&net.FlagBroadcast != 0,
			})
		}
	}

	// Loopback goes whether or not an interface was listed for it: agents
	// on this machine are found through it, and it needs no real network.
	lo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(loopback)})
	if err != nil {
		for _, s := range socks {
			s.conn.Close()
		}
		return nil, fmt.Errorf("discover: binding %s: %w", loopback, err)
	}
	// Nothing is broadcast from here, but a hint may name a broadcast
	// address.
	if err := setBroadcast(lo); err != nil {
		logf("discover: %s: SO_BROADCAST: %v", loopback, err)
	}
	return append(socks, &probeSock{conn: lo, ifi: loIfi, local: netip.MustParseAddr(loopback)}), nil
}

// destinations is where this socket sends: hints first, then what covers the
// devices nobody has an address for, then multicast. Loopback and the other
// sockets keep to their own kind of address, since a datagram from one does
// not reach the other.
func (s *probeSock) destinations(port int, multicast bool, hints []netip.AddrPort, n nonces) []probeDest {
	var dests []probeDest
	seen := map[netip.AddrPort]bool{}
	add := func(ap netip.AddrPort, via string) {
		if seen[ap] {
			return
		}
		seen[ap] = true
		dests = append(dests, probeDest{addr: ap, via: via, nonce: n.forDest(ap, via)})
	}
	for _, h := range hints {
		if h.Addr().IsLoopback() == s.local.IsLoopback() {
			add(h, ViaUnicast)
		}
	}
	if s.local.IsLoopback() {
		add(netip.AddrPortFrom(s.local, uint16(port)), ViaUnicast)
	} else if s.broadcast {
		if s.prefix > 0 && s.prefix < 32 {
			if bc := broadcastAddr(s.local, s.prefix); bc != s.local {
				add(netip.AddrPortFrom(bc, uint16(port)), ViaBroadcast)
			}
		}
		add(netip.AddrPortFrom(limitedBroadcast, uint16(port)), ViaBroadcast)
	}
	if multicast && s.ifi != nil {
		add(netip.AddrPortFrom(multicastGroup, uint16(port)), ViaMulticast)
	}
	return dests
}

// broadcastAddr is the broadcast address of the network addr is in.
func broadcastAddr(addr netip.Addr, bits int) netip.Addr {
	b := addr.As4()
	mask := net.CIDRMask(bits, 32)
	for i := range b {
		b[i] |= ^mask[i]
	}
	return netip.AddrFrom4(b)
}

func (s *probeSock) send(ctx context.Context, keyFP [32]byte, logf func(string, ...any)) {
	if slices.ContainsFunc(s.dests, func(d probeDest) bool { return d.via == ViaMulticast }) {
		// A socket bound to an address would otherwise send multicast
		// through whatever interface the routing table picks. TTL 1 keeps
		// it in the network it goes out on.
		s.mc = ipv4.NewPacketConn(s.conn)
		if err := s.mc.SetMulticastInterface(s.ifi); err != nil {
			logf("discover: %s: sending multicast through %s: %v; skipped", s.local, s.ifi.Name, err)
			s.mc = nil
		} else if err := s.mc.SetMulticastTTL(1); err != nil {
			logf("discover: %s: multicast TTL: %v", s.local, err)
		}
	}
	s.sent = time.Now()
	s.answered, s.failed = map[[16]byte]bool{}, map[netip.AddrPort]bool{}
	s.transmit(ctx, s.dests, keyFP, logf)
}

// askAgain sends once more every probe of this socket that no announce has
// echoed, and returns what it asked. A probe is one datagram, and datagrams
// are lost: on a Wi-Fi, and measured on no more than a virtual switch
// between two systems on one machine (spikes.md, the 66th item). A round
// collects for its whole Timeout anyway, so the second asking costs nothing
// when the first was answered, since then there is nothing to ask again.
func (s *probeSock) askAgain(ctx context.Context, keyFP [32]byte, logf func(string, ...any)) []probeDest {
	silent := s.silent()
	s.transmit(ctx, silent, keyFP, logf)
	return silent
}

// silent is what there is to ask again: every probe of this socket that was
// sent and has not been answered. One that could not be sent at all is left
// out, since asking again comes to the same thing.
func (s *probeSock) silent() []probeDest {
	var silent []probeDest
	for _, d := range s.dests {
		if !s.answered[d.nonce] && !s.failed[d.addr] {
			silent = append(silent, d)
		}
	}
	return silent
}

// saidAgain is what came of the second asking, said once the round is over,
// and only when it made a difference. An address a device has left is asked
// twice in every round until it is forgotten, and a network with no device
// on it answers nothing either time: neither is news.
func (s *probeSock) saidAgain(asked []probeDest, logf func(string, ...any)) {
	rescued := 0
	for _, d := range asked {
		if s.answered[d.nonce] {
			rescued++
		}
	}
	if rescued > 0 {
		logf("discover: %s: %d of %d probes answered only when asked again", s.local, rescued, len(asked))
	}
}

// transmit sends a probe to each of dests. What could not be sent is
// remembered as such, and said once for all: a socket bound to one of a
// machine's addresses often cannot send to an address that belongs to
// another of its connections (Windows refuses: network unreachable), and a
// machine with a few virtual adapters has that for most of its probes. A
// probe that is not sent is not one to ask again; that the others go is
// why every socket sends each hint.
func (s *probeSock) transmit(ctx context.Context, dests []probeDest, keyFP [32]byte, logf func(string, ...any)) {
	unsent, first := 0, error(nil)
	for _, d := range dests {
		if ctx.Err() != nil {
			break
		}
		if d.via == ViaMulticast && s.mc == nil {
			continue
		}
		pkt := MarshalProbe(Probe{Nonce: d.nonce, KeyFP: keyFP})
		var err error
		if d.via == ViaMulticast {
			_, err = s.mc.WriteTo(pkt, nil, udpAddr(d.addr))
		} else {
			_, err = s.conn.WriteToUDP(pkt, udpAddr(d.addr))
		}
		if err != nil {
			unsent++
			s.failed[d.addr] = true
			if first == nil {
				first = err
			}
		}
	}
	if unsent > 0 {
		logf("discover: %s: %d of %d probes could not be sent from here; the first would not go: %v", s.local, unsent, len(dests), first)
	}
}

// collect reads the announces that come to this socket until Timeout has
// passed since its probes were sent. Half way through, askAgain; at the end,
// what that came to.
func (s *probeSock) collect(ctx context.Context, run *probeRun, keyFP [32]byte, logf func(string, ...any)) {
	buf := make([]byte, readBuf)
	end := s.sent.Add(run.timeout)
	again := s.sent.Add(run.timeout / 2)
	var askedAgain []probeDest
	for {
		deadline := end
		if !again.IsZero() {
			deadline = again
		}
		_ = s.conn.SetReadDeadline(deadline)
		n, from, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if isTimeout(err) {
				if again.IsZero() {
					s.saidAgain(askedAgain, logf)
					return
				}
				again = time.Time{}
				askedAgain = s.askAgain(ctx, keyFP, logf)
				if ctx.Err() != nil {
					return
				}
				continue
			}
			logf("discover: %s: reading announces: %v", s.local, err)
			if !sleepFor(ctx, 10*time.Millisecond) {
				return
			}
			continue
		}
		if an, ok := run.add(buf[:n], from, s); ok {
			s.answered[an.Nonce] = true
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// resultKey is a device seen from one address.
type resultKey struct {
	id     string
	source netip.AddrPort
}

// probeRun is the state of one Probe call, shared by its sockets' goroutines.
type probeRun struct {
	timeout time.Duration
	nonces  nonces
	logf    func(format string, args ...any)

	mu      sync.Mutex
	results map[resultKey]*Result
}

// add takes one datagram that reached s. Announces that echo no nonce of
// this round are not replies to it, and are ignored without a log: every
// socket of every prober on the LAN gets everybody else's. It says whether
// the datagram was such a reply, and which probe's, for the socket to know
// what has been answered.
func (run *probeRun) add(buf []byte, from *net.UDPAddr, s *probeSock) (Announce, bool) {
	rtt := time.Since(s.sent)
	an, err := ParseAnnounce(buf)
	if err != nil {
		// As on the agent: a line only for what clearly is a Tailpaw
		// announce, since anyone on the LAN can send here.
		if bytes.HasPrefix(buf, []byte(magic)) {
			run.logf("discover: ignoring announce from %s: %v", from, err)
		}
		return Announce{}, false
	}
	aim, ok := run.nonces.byNonce[an.Nonce]
	if !ok {
		return Announce{}, false
	}
	// For a probe sent to one address, the device is at that address,
	// whoever handed the announce back. A proxy that carries the datagram
	// on, as one does with a probe routed into a TUN adapter of its own,
	// brings the reply back with an address of its own on it. Taken for
	// the device's, that address is the proxy's, and what answers on its
	// port is whatever this machine runs there (measured: 198.18.0.1,
	// the address of a Mihomo TUN, recorded as a device's place on the
	// LAN).
	source := unmap(from.AddrPort())
	if aim.via == ViaUnicast {
		source = aim.dest
	}
	key := resultKey{id: an.Device.ID, source: source}

	run.mu.Lock()
	defer run.mu.Unlock()
	if r, ok := run.results[key]; ok {
		r.RTT = min(r.RTT, rtt)
		return an, true
	}
	run.results[key] = &Result{Device: an.Device, Source: key.source, Via: aim.via, RTT: rtt}
	return an, true
}

func (run *probeRun) sorted() []Result {
	out := make([]Result, 0, len(run.results))
	for _, r := range run.results {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Device.ID != out[j].Device.ID {
			return out[i].Device.ID < out[j].Device.ID
		}
		return lessAddrPort(out[i].Source, out[j].Source)
	})
	return out
}
