package discover

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeAgent answers probes the way an agent does, from a fixed description,
// and records what it was asked. reply, when set, replaces the normal answer
// with the datagrams to send back for a probe; n counts the probes so far.
type fakeAgent struct {
	dev   Device
	fp    [32]byte // the key fingerprint it says is enrolled
	reply func(p Probe, n int) [][]byte

	mu     sync.Mutex
	probes []Probe
}

// startFakeAgent serves a until the test ends and returns its port.
func startFakeAgent(t *testing.T, a *fakeAgent) int {
	t.Helper()
	conn, err := net.ListenUDP("udp4", loopbackAddr(0))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, readBuf)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			p, err := ParseProbe(buf[:n])
			if err != nil {
				continue
			}
			a.mu.Lock()
			a.probes = append(a.probes, p)
			count := len(a.probes)
			a.mu.Unlock()
			var replies [][]byte
			if a.reply != nil {
				replies = a.reply(p, count)
			} else {
				dev := a.dev
				dev.Known = p.KeyFP == a.fp
				b, err := MarshalAnnounce(Announce{Nonce: p.Nonce, Device: dev})
				if err != nil {
					t.Errorf("marshaling the announce: %v", err)
					continue
				}
				replies = [][]byte{b}
			}
			for _, b := range replies {
				conn.WriteToUDP(b, from) //nolint:errcheck // a prober that went away ends nothing here
			}
		}
	}()
	t.Cleanup(func() {
		conn.Close()
		<-done
	})
	return conn.LocalAddr().(*net.UDPAddr).Port
}

func (a *fakeAgent) probeCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.probes)
}

func mustAnnounce(t *testing.T, a Announce) []byte {
	t.Helper()
	b, err := MarshalAnnounce(a)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// unusedPort is a loopback port nothing listens on.
func unusedPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenUDP("udp4", loopbackAddr(0))
	if err != nil {
		t.Fatal(err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	return port
}

// logLines is a Logf that keeps what it is given, for a test to look at.
// The prober logs from goroutines of its own, one writer at a time here.
type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

// with is what was logged that says word.
func (l *logLines) with(word string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var found []string
	for _, line := range l.lines {
		if strings.Contains(line, word) {
			found = append(found, line)
		}
	}
	return found
}

func TestProberFindsResponder(t *testing.T) {
	enrolled := [32]byte{1}
	id := &fakeIdentity{dev: testDevice("aa"), pairing: true, enrolled: map[[32]byte]bool{enrolled: true}}
	_, port := startResponder(t, id, ModeOpen)

	for _, tc := range []struct {
		name  string
		fp    [32]byte
		known bool
	}{
		{"enrolled key", enrolled, true},
		{"unknown key", [32]byte{2}, false},
		{"no key", [32]byte{}, false},
	} {
		p := &Prober{Port: port, Timeout: 250 * time.Millisecond, Interfaces: noInterfaces, Logf: testLogf(t, "prober")}
		results, err := p.Probe(context.Background(), tc.fp)
		if err != nil {
			t.Fatalf("%s: Probe: %v", tc.name, err)
		}
		r := oneResult(t, results, "nodekey:aa")
		want := testDevice("aa")
		want.Known, want.Pairing = tc.known, true
		if r.Device != want {
			t.Errorf("%s: device = %+v, want %+v", tc.name, r.Device, want)
		}
		if r.Via != ViaUnicast {
			t.Errorf("%s: Via = %q, want %q", tc.name, r.Via, ViaUnicast)
		}
		if want := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)); r.Source != want {
			t.Errorf("%s: Source = %v, want %v", tc.name, r.Source, want)
		}
		if r.RTT < 0 || r.RTT > p.Timeout {
			t.Errorf("%s: RTT = %v", tc.name, r.RTT)
		}
	}
}

func TestProberHint(t *testing.T) {
	a := &fakeAgent{dev: testDevice("hint")}
	port := startFakeAgent(t, a)

	for _, tc := range []struct {
		name string
		port int
		hint string
	}{
		{"host and port", 0, fmt.Sprintf("127.0.0.1:%d", port)},
		{"host on its own, which means Port", port, "127.0.0.1"},
		{"a name", port, fmt.Sprintf("localhost:%d", port)},
	} {
		before := a.probeCount()
		p := &Prober{Port: tc.port, Timeout: 250 * time.Millisecond, Hints: []string{tc.hint}, Interfaces: noInterfaces, Logf: testLogf(t, "prober")}
		results, err := p.Probe(context.Background(), [32]byte{})
		if err != nil {
			t.Fatalf("%s: Probe: %v", tc.name, err)
		}
		r := oneResult(t, results, "nodekey:hint")
		if r.Via != ViaUnicast || r.Source.Port() != uint16(port) {
			t.Errorf("%s: Via = %q, Source = %v", tc.name, r.Via, r.Source)
		}
		// One address is probed once, not once for being the loopback
		// address and again for being a hint.
		if got := a.probeCount() - before; got != 1 {
			t.Errorf("%s: the agent got %d probes, want 1", tc.name, got)
		}
	}
}

func TestProberFindsResponderByHint(t *testing.T) {
	// A real responder behind a hint, with no interface to probe from.
	id := &fakeIdentity{dev: testDevice("hinted"), pairing: true}
	_, port := startResponder(t, id, ModeOpen)

	p := &Prober{Hints: []string{fmt.Sprintf("127.0.0.1:%d", port)}, Timeout: 250 * time.Millisecond, Interfaces: noInterfaces, Logf: testLogf(t, "prober")}
	results, err := p.Probe(context.Background(), [32]byte{})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	r := oneResult(t, results, "nodekey:hinted")
	want := testDevice("hinted")
	want.Pairing = true
	if r.Device != want || r.Via != ViaUnicast {
		t.Fatalf("got %+v via %s, want %+v via %s", r.Device, r.Via, want, ViaUnicast)
	}
	if want := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)); r.Source != want {
		t.Fatalf("Source = %v, want %v", r.Source, want)
	}
}

func TestProberIgnoresForeignAnnounces(t *testing.T) {
	a := &fakeAgent{dev: testDevice("real")}
	a.reply = func(p Probe, _ int) [][]byte {
		// What a stranger on the LAN could send, alongside the truth.
		// Only the last one is a reply to this round's probe, and only it
		// may become a result.
		stale := bytes.Clone(mustAnnounce(t, Announce{Device: testDevice("stale")}))
		other := NewNonce()
		copy(stale[headerLen:], other[:]) // a reply to some other round
		return [][]byte{
			stale,
			mustAnnounce(t, Announce{Device: testDevice("spoof")}), // the all-zero nonce
			announcePacket(p.Nonce, `{"id":"nodekey:nohostkey"}`),  // the right nonce, no device
			append(mustAnnounce(t, Announce{Nonce: p.Nonce, Device: testDevice("trailing")}), 0),
			mustAnnounce(t, Announce{Nonce: p.Nonce, Device: testDevice("real")}),
		}
	}
	port := startFakeAgent(t, a)

	p := &Prober{Port: port, Timeout: 250 * time.Millisecond, Interfaces: noInterfaces, Logf: testLogf(t, "prober")}
	results, err := p.Probe(context.Background(), [32]byte{})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if len(results) != 1 || results[0].Device.ID != "nodekey:real" {
		t.Fatalf("results = %+v, want only the device whose announce echoes this round's probe", results)
	}
}

func TestProberMergesReplies(t *testing.T) {
	a := &fakeAgent{dev: testDevice("aa")}
	a.reply = func(p Probe, _ int) [][]byte {
		b := mustAnnounce(t, Announce{Nonce: p.Nonce, Device: a.dev})
		return [][]byte{b, bytes.Clone(b), bytes.Clone(b)}
	}
	port := startFakeAgent(t, a)

	p := &Prober{Port: port, Timeout: 250 * time.Millisecond, Interfaces: noInterfaces, Logf: testLogf(t, "prober")}
	results, err := p.Probe(context.Background(), [32]byte{})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("got %d results for one device answering three times, want 1: %+v", len(results), results)
	}
}

func TestProbeRunAdd(t *testing.T) {
	run := &probeRun{nonces: newNonces(), results: map[resultKey]*Result{}, logf: testLogf(t, "run")}
	s := &probeSock{}
	here := netip.MustParseAddrPort("127.0.0.1:47474")

	// announce delivers a reply, sent ago, to a probe that was sent by way
	// of via to where, and says who handed it back when that was not the
	// device: a proxy that carried the probe on.
	announce := func(via string, where netip.AddrPort, id string, ago time.Duration, handedBack *net.UDPAddr) {
		t.Helper()
		s.sent = time.Now().Add(-ago)
		from := udpAddr(where)
		if handedBack != nil {
			from = handedBack
		}
		run.add(mustAnnounce(t, Announce{Nonce: run.nonces.forDest(where, via), Device: testDevice(id)}), from, s)
	}
	announce(ViaUnicast, here, "aa", 5*time.Millisecond, nil)
	announce(ViaBroadcast, here, "aa", 2*time.Millisecond, nil) // the same device from the same address
	announce(ViaMulticast, here, "cc", 3*time.Millisecond, nil)
	announce(ViaBroadcast, here, "bb", 4*time.Millisecond, nil)
	announce(ViaUnicast, netip.MustParseAddrPort("127.0.0.1:47475"), "aa", time.Millisecond, nil)
	// A probe sent to a device's address comes back with another address
	// on it, the proxy's: the device is where the probe was sent, and the
	// proxy's address is not recorded as anyone's.
	proxy := &net.UDPAddr{IP: net.IPv4(198, 18, 0, 1), Port: DefaultPort}
	announce(ViaUnicast, netip.MustParseAddrPort("192.168.1.20:47474"), "relayed", 6*time.Millisecond, proxy)
	// A broadcast answered by the proxy's address is just that: nothing
	// says where the device was.
	announce(ViaBroadcast, here, "proxied", 7*time.Millisecond, proxy)
	s.sent = time.Now().Add(-time.Millisecond)
	run.add(mustAnnounce(t, Announce{Device: testDevice("zz")}), udpAddr(here), s) // a reply to nobody's probe

	got := run.sorted()
	want := []struct {
		id     string
		source netip.AddrPort
		via    string
		rtt    time.Duration
	}{
		// One result per device and address, with the way it first
		// answered and its fastest round trip.
		{"nodekey:aa", here, ViaUnicast, 2 * time.Millisecond},
		{"nodekey:aa", netip.MustParseAddrPort("127.0.0.1:47475"), ViaUnicast, time.Millisecond},
		{"nodekey:bb", here, ViaBroadcast, 4 * time.Millisecond},
		{"nodekey:cc", here, ViaMulticast, 3 * time.Millisecond},
		{"nodekey:proxied", netip.MustParseAddrPort("198.18.0.1:47474"), ViaBroadcast, 7 * time.Millisecond},
		{"nodekey:relayed", netip.MustParseAddrPort("192.168.1.20:47474"), ViaUnicast, 6 * time.Millisecond},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d results, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		r := got[i]
		if r.Device.ID != w.id || r.Source != w.source || r.Via != w.via {
			t.Errorf("result %d = %s from %v via %s, want %s from %v via %s", i, r.Device.ID, r.Source, r.Via, w.id, w.source, w.via)
		}
		if r.RTT < w.rtt || r.RTT-w.rtt > 10*time.Millisecond {
			t.Errorf("result %d: RTT = %v, want about %v", i, r.RTT, w.rtt)
		}
	}
}

func TestDestinations(t *testing.T) {
	lan := &net.Interface{Index: 7, Name: "lan", Flags: net.FlagUp | net.FlagBroadcast | net.FlagMulticast}
	tun := &net.Interface{Index: 8, Name: "tun", Flags: net.FlagUp}
	lo := &net.Interface{Index: 1, Name: "lo", Flags: net.FlagUp | net.FlagLoopback}
	hints := []netip.AddrPort{
		netip.MustParseAddrPort("10.0.0.9:47474"),     // another network
		netip.MustParseAddrPort("192.168.1.20:47474"), // on the LAN
		netip.MustParseAddrPort("127.0.0.1:5000"),     // on this machine
	}
	addr := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	onLAN := []string{"10.0.0.9:47474 unicast", "192.168.1.20:47474 unicast"}
	for _, tc := range []struct {
		name      string
		sock      *probeSock
		multicast bool
		port      int
		want      []string
	}{
		{
			name:      "LAN address in a /24",
			sock:      &probeSock{ifi: lan, local: addr("192.168.1.5"), prefix: 24, broadcast: true},
			multicast: true,
			want: []string{
				"10.0.0.9:47474 unicast", "192.168.1.20:47474 unicast",
				"192.168.1.255:47474 broadcast", "255.255.255.255:47474 broadcast",
				"239.255.47.47:47474 multicast",
			},
		},
		{
			name: "LAN address in a /20: the broadcast address follows the prefix",
			sock: &probeSock{ifi: lan, local: addr("192.168.192.1"), prefix: 20, broadcast: true},
			want: []string{
				"10.0.0.9:47474 unicast", "192.168.1.20:47474 unicast",
				"192.168.207.255:47474 broadcast", "255.255.255.255:47474 broadcast",
			},
		},
		{
			name: "/32: no subnet to broadcast in",
			sock: &probeSock{ifi: lan, local: addr("203.0.113.9"), prefix: 32, broadcast: true},
			want: []string{"10.0.0.9:47474 unicast", "192.168.1.20:47474 unicast", "255.255.255.255:47474 broadcast"},
		},
		{
			name: "/31: the other address of the link",
			sock: &probeSock{ifi: lan, local: addr("10.1.2.0"), prefix: 31, broadcast: true},
			want: []string{"10.0.0.9:47474 unicast", "192.168.1.20:47474 unicast", "10.1.2.1:47474 broadcast", "255.255.255.255:47474 broadcast"},
		},
		{
			name: "/31, seen from the other end",
			sock: &probeSock{ifi: lan, local: addr("10.1.2.1"), prefix: 31, broadcast: true},
			want: []string{"10.0.0.9:47474 unicast", "192.168.1.20:47474 unicast", "255.255.255.255:47474 broadcast"},
		},
		{
			name:      "an interface without broadcast",
			sock:      &probeSock{ifi: tun, local: addr("10.9.8.7"), prefix: 32},
			multicast: true,
			want:      []string{"10.0.0.9:47474 unicast", "192.168.1.20:47474 unicast", "239.255.47.47:47474 multicast"},
		},
		{
			name: "multicast not asked for",
			sock: &probeSock{ifi: tun, local: addr("10.9.8.7"), prefix: 32},
			want: onLAN,
		},
		{
			name:      "loopback",
			sock:      &probeSock{ifi: lo, local: addr("127.0.0.1")},
			multicast: true,
			port:      5000,
			want:      []string{"127.0.0.1:5000 unicast", "239.255.47.47:5000 multicast"},
		},
		{
			// Nothing to send multicast through, and no other socket
			// for the loopback hint: the hint is the loopback probe.
			name:      "loopback without an interface to name",
			sock:      &probeSock{local: addr("127.0.0.1")},
			multicast: true,
			port:      5000,
			want:      []string{"127.0.0.1:5000 unicast"},
		},
	} {
		n := newNonces()
		port := tc.port
		if port == 0 {
			port = DefaultPort
		}
		var got []string
		for _, d := range tc.sock.destinations(port, tc.multicast, hints, n) {
			got = append(got, fmt.Sprintf("%s %s", d.addr, d.via))
			if d.nonce != n.forDest(d.addr, d.via) {
				t.Errorf("%s: probe to %s carries another nonce than the place it is sent to", tc.name, d.addr)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: destinations = %v, want %v", tc.name, got, tc.want)
		}
	}
	// No two places share a nonce, and no place shares one with a way of
	// reaching every device at once; a place asked for twice has one.
	n := newNonces()
	first := n.forDest(netip.MustParseAddrPort("127.0.0.1:47474"), ViaUnicast)
	seen := map[[16]byte]string{n.byVia[ViaBroadcast]: ViaBroadcast, n.byVia[ViaMulticast]: ViaMulticast, first: "127.0.0.1:47474"}
	for _, place := range []string{"127.0.0.1:47475", "127.0.0.2:47474", "10.0.0.9:47474"} {
		nonce := n.forDest(netip.MustParseAddrPort(place), ViaUnicast)
		if way, taken := seen[nonce]; taken {
			t.Fatalf("%s shares a nonce with %s", place, way)
		}
		seen[nonce] = place
	}
	if again := n.forDest(netip.MustParseAddrPort("127.0.0.1:47474"), ViaUnicast); again != first {
		t.Fatal("a place asked for twice was given two nonces")
	}
	if n.byNonce[first] != (aim{via: ViaUnicast, dest: netip.MustParseAddrPort("127.0.0.1:47474")}) {
		t.Errorf("what the first nonce was sent to = %+v", n.byNonce[first])
	}
}

func TestBroadcastAddr(t *testing.T) {
	for _, tc := range []struct {
		addr string
		bits int
		want string
	}{
		{"192.168.1.5", 24, "192.168.1.255"},
		{"192.168.192.1", 20, "192.168.207.255"}, // 192.168.192.0/20 runs to 192.168.207.255
		{"192.168.207.9", 20, "192.168.207.255"},
		{"10.1.2.3", 8, "10.255.255.255"},
		{"169.254.3.4", 16, "169.254.255.255"},
		{"10.1.2.0", 31, "10.1.2.1"},
		{"198.18.0.1", 30, "198.18.0.3"},
	} {
		if got := broadcastAddr(netip.MustParseAddr(tc.addr), tc.bits); got.String() != tc.want {
			t.Errorf("broadcastAddr(%s, %d) = %v, want %s", tc.addr, tc.bits, got, tc.want)
		}
	}
}

func TestResolveHints(t *testing.T) {
	logf := testLogf(t, "prober")
	hints := []string{
		"127.0.0.1",       // host on its own
		"127.0.0.1:5000",  // host and port
		"127.0.0.1:5000",  // again
		"",                // nothing
		"127.0.0.1:bad",   // a port that is not one
		"127.0.0.1:70000", // a port that cannot be
		"127.0.0.1:",      // a port that is missing
		"[::1]:5000",      // not an IPv4 address
	}
	got := resolveHints(context.Background(), hints, DefaultPort, time.Second, logf)
	// Sorted by address and port, so that the probes go out in an order
	// that can be compared.
	want := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:5000"), netip.MustParseAddrPort("127.0.0.1:47474")}
	if !slices.Equal(got, want) {
		t.Errorf("resolveHints = %v, want %v", got, want)
	}

	// A name nobody answers for is skipped as well, and does not hold
	// things up past the budget. (Which names fail is the resolver's
	// business, so the test asserts only that it returns in time.)
	started := time.Now()
	resolveHints(context.Background(), []string{"no-such-host.invalid"}, DefaultPort, 200*time.Millisecond, logf)
	if took := time.Since(started); took > 3*time.Second {
		t.Errorf("resolving a name nobody answers for took %v", took)
	}
}

func TestProberFindsNothing(t *testing.T) {
	p := &Prober{Port: unusedPort(t), Timeout: 200 * time.Millisecond, Interfaces: noInterfaces, Logf: testLogf(t, "prober")}
	started := time.Now()
	results, err := p.Probe(context.Background(), [32]byte{})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("Probe found %+v where nothing listens", results)
	}
	// The window is the whole wait, not a return on the first silence.
	if took := time.Since(started); took < p.Timeout || took > 10*p.Timeout {
		t.Errorf("Probe took %v, want its %v window", took, p.Timeout)
	}
}

func TestProberContextDone(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	p := &Prober{Port: unusedPort(t), Timeout: 5 * time.Second, Interfaces: noInterfaces, Logf: testLogf(t, "prober")}
	started := time.Now()
	results, err := p.Probe(ctx, [32]byte{})
	if !errors.Is(err, context.DeadlineExceeded) || results != nil {
		t.Fatalf("Probe with its ctx ended: %+v, %v; want nil, context.DeadlineExceeded", results, err)
	}
	if took := time.Since(started); took > 3*time.Second {
		t.Errorf("Probe took %v to notice its ctx ending", took)
	}

	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if _, err := (&Prober{}).Probe(ctx, [32]byte{}); !errors.Is(err, context.Canceled) {
		t.Errorf("Probe with a ctx that ended before it began: %v, want context.Canceled", err)
	}
}

func TestProberRefuses(t *testing.T) {
	ctx := context.Background()
	for _, port := range []int{-1, 65536} {
		if _, err := (&Prober{Port: port, Interfaces: noInterfaces}).Probe(ctx, [32]byte{}); err == nil {
			t.Errorf("Probe accepted port %d", port)
		}
	}
	boom := errors.New("boom")
	p := &Prober{Port: unusedPort(t), Interfaces: func() ([]net.Interface, error) { return nil, boom }}
	if _, err := p.Probe(ctx, [32]byte{}); !errors.Is(err, boom) {
		t.Errorf("Probe with interfaces it cannot list: %v, want boom", err)
	}
}

func TestProberMulticastLoopback(t *testing.T) {
	lo := loopbackInterface(t)
	// An agent that can tell how each of the probes it gets arrived.
	conn, port := listenLikeTests(t)
	d := newDstConn(conn)
	if !d.knowsDst() {
		t.Skip("this system does not report where a datagram was sent to")
	}
	joinMulticast(t, conn, lo)

	var mu sync.Mutex
	seen := map[string]int{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, readBuf)
		for {
			n, src, dst, err := d.readFrom(buf)
			if err != nil {
				return
			}
			p, err := ParseProbe(buf[:n])
			if err != nil {
				continue
			}
			mu.Lock()
			seen[dst.String()]++
			mu.Unlock()
			if b, err := MarshalAnnounce(Announce{Nonce: p.Nonce, Device: testDevice("mc")}); err == nil {
				conn.WriteToUDP(b, src) //nolint:errcheck // a prober that went away ends nothing here
			}
		}
	}()
	t.Cleanup(func() {
		conn.Close()
		<-done
	})

	for _, multicast := range []bool{true, false} {
		mu.Lock()
		clear(seen)
		mu.Unlock()
		p := &Prober{Port: port, Timeout: 300 * time.Millisecond, Multicast: multicast, Interfaces: onlyLoopback(t), Logf: testLogf(t, "prober")}
		results, err := p.Probe(context.Background(), [32]byte{})
		if err != nil {
			t.Fatalf("Probe: %v", err)
		}
		oneResult(t, results, "nodekey:mc")
		mu.Lock()
		unicast, group := seen["127.0.0.1"], seen[multicastGroup.String()]
		mu.Unlock()
		if unicast == 0 {
			t.Fatalf("multicast=%v: no probe arrived by unicast; seen %v", multicast, seen)
		}
		if multicast && group == 0 {
			t.Fatalf("no probe arrived through %s on loopback; seen %v", MulticastGroup, seen)
		}
		if !multicast && group != 0 {
			t.Fatalf("a multicast probe went out unasked; seen %v", seen)
		}
		t.Logf("multicast=%v: probes by unicast=%d, by multicast=%d", multicast, unicast, group)
	}
}

// TestProbeAnswerHandedBackFromElsewhere is a probe sent to a device's
// address whose answer comes back with another address on it: what a
// proxy that carried the datagram on does, as Mihomo's TUN does with a
// probe routed into it. The device is recorded where the probe was sent.
// The proxy's address used to be taken for the device's, and whatever
// listened on that address's port was then taken for the device.
func TestProbeAnswerHandedBackFromElsewhere(t *testing.T) {
	dev := testDevice("aa")
	// The device's address: a listener that answers from a socket of its
	// own, on another port.
	device, err := net.ListenUDP("udp4", loopbackAddr(0))
	if err != nil {
		t.Fatal(err)
	}
	elsewhere, err := net.ListenUDP("udp4", loopbackAddr(0))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, readBuf)
		for {
			n, from, err := device.ReadFromUDP(buf)
			if err != nil {
				return
			}
			p, err := ParseProbe(buf[:n])
			if err != nil {
				continue
			}
			b, err := MarshalAnnounce(Announce{Nonce: p.Nonce, Device: dev})
			if err != nil {
				continue
			}
			elsewhere.WriteToUDP(b, from) //nolint:errcheck // a prober that went away ends nothing here
		}
	}()
	t.Cleanup(func() {
		device.Close()    //nolint:errcheck // closing
		elsewhere.Close() //nolint:errcheck // closing
		<-done
	})
	port := device.LocalAddr().(*net.UDPAddr).Port
	if proxyPort := elsewhere.LocalAddr().(*net.UDPAddr).Port; proxyPort == port {
		t.Fatalf("both sockets got port %d", port)
	}

	p := &Prober{Port: port, Timeout: time.Second, Interfaces: noInterfaces, Logf: testLogf(t, "prober")}
	results, err := p.Probe(context.Background(), [32]byte{})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1: %+v", len(results), results)
	}
	r := results[0]
	if want := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)); r.Source != want {
		t.Errorf("Source = %v, want %v: where the probe was sent, not where the answer came from", r.Source, want)
	}
}

// TestProberAsksAgainWhatWasNotAnswered: a probe is one datagram and one
// datagram does get lost. Half way through the round what nobody answered
// is asked once more, so that a device is found on the second asking and in
// the time the round takes anyway.
func TestProberAsksAgainWhatWasNotAnswered(t *testing.T) {
	a := &fakeAgent{dev: testDevice("lost")}
	a.reply = func(p Probe, n int) [][]byte {
		if n == 1 {
			return nil // the first probe never arrived
		}
		return [][]byte{mustAnnounce(t, Announce{Nonce: p.Nonce, Device: a.dev})}
	}
	port := startFakeAgent(t, a)
	var logs logLines
	p := &Prober{Port: port, Timeout: 400 * time.Millisecond, Interfaces: noInterfaces, Logf: logs.logf}

	began := time.Now()
	results, err := p.Probe(context.Background(), [32]byte{})
	took := time.Since(began)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	r := oneResult(t, results, "nodekey:lost")
	if r.Via != ViaUnicast {
		t.Errorf("found via %q, want %q", r.Via, ViaUnicast)
	}
	// Twice, no more, and for the same probe as far as the device can tell.
	if got := a.probeCount(); got != 2 {
		t.Errorf("the agent got %d probes, want 2", got)
	}
	a.mu.Lock()
	same := len(a.probes) == 2 && a.probes[0].Nonce == a.probes[1].Nonce
	a.mu.Unlock()
	if !same {
		t.Error("the second asking was not the first probe sent again")
	}
	// The answer came to the second asking: it counts as the slow answer it
	// was, and the round did not run longer for it.
	if r.RTT < p.Timeout/2 {
		t.Errorf("RTT = %v, want at least the half of the round after which it was asked again", r.RTT)
	}
	if took < p.Timeout/2 || took > p.Timeout+200*time.Millisecond {
		t.Errorf("the round took %v, want about its %v", took, p.Timeout)
	}
	// Said at the end of the round, since it made the difference.
	if said := logs.with("asked again"); len(said) != 1 || said[0] != "discover: 127.0.0.1: 1 of 1 probes answered only when asked again" {
		t.Errorf("the log says %q of the second asking", said)
	}
}

// TestProberAsksTwiceAtMost: what never answers is asked once more, and
// then the round is over, in the time it always took.
func TestProberAsksTwiceAtMost(t *testing.T) {
	a := &fakeAgent{dev: testDevice("silent")}
	a.reply = func(Probe, int) [][]byte { return nil }
	port := startFakeAgent(t, a)
	var logs logLines
	p := &Prober{Port: port, Timeout: 300 * time.Millisecond, Interfaces: noInterfaces, Logf: logs.logf}

	began := time.Now()
	results, err := p.Probe(context.Background(), [32]byte{})
	took := time.Since(began)
	if err != nil || len(results) != 0 {
		t.Fatalf("Probe = %+v, %v, want nothing found", results, err)
	}
	if got := a.probeCount(); got != 2 {
		t.Errorf("the agent got %d probes, want 2: the asking and one more", got)
	}
	if took > p.Timeout+200*time.Millisecond {
		t.Errorf("the round took %v, want about its %v", took, p.Timeout)
	}
	// It made no difference here, so it is not news: an address a device
	// has left would otherwise be a line in every round.
	if said := logs.with("asked again"); len(said) != 0 {
		t.Errorf("the log says %q of a second asking that came to nothing", said)
	}
}

// TestProberAsksAgainOnlyTheSilent: of two addresses remembered, one
// answers at once and the other only the second time. The first is not
// asked again.
func TestProberAsksAgainOnlyTheSilent(t *testing.T) {
	quick := &fakeAgent{dev: testDevice("quick")}
	quickPort := startFakeAgent(t, quick)
	slow := &fakeAgent{dev: testDevice("slow")}
	slow.reply = func(p Probe, n int) [][]byte {
		if n == 1 {
			return nil
		}
		return [][]byte{mustAnnounce(t, Announce{Nonce: p.Nonce, Device: slow.dev})}
	}
	slowPort := startFakeAgent(t, slow)
	// A port nothing answers on, so that an agent running on this machine
	// is not found by the loopback probe every round sends.
	p := &Prober{
		Port: unusedPort(t), Timeout: 400 * time.Millisecond, Interfaces: noInterfaces, Logf: testLogf(t, "prober"),
		Hints: []string{fmt.Sprintf("127.0.0.1:%d", quickPort), fmt.Sprintf("127.0.0.1:%d", slowPort)},
	}
	results, err := p.Probe(context.Background(), [32]byte{})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	oneResult(t, results, "nodekey:quick")
	oneResult(t, results, "nodekey:slow")
	if got := quick.probeCount(); got != 1 {
		t.Errorf("the agent that answered was asked %d times, want once", got)
	}
	if got := slow.probeCount(); got != 2 {
		t.Errorf("the agent that did not answer was asked %d times, want twice", got)
	}
}

// TestSilentIsWhatWasSentAndNotAnswered: of a socket's probes, the ones to
// ask again are those that were sent and got no answer. One that was
// answered is left alone, and one that could not be sent at all: asking it
// again comes to the same thing.
func TestSilentIsWhatWasSentAndNotAnswered(t *testing.T) {
	answered, refused, waves, lost := [16]byte{1}, [16]byte{2}, [16]byte{3}, [16]byte{4}
	here := netip.MustParseAddrPort("192.168.1.5:47474")
	gone := netip.MustParseAddrPort("10.0.0.9:47474")
	subnet := netip.MustParseAddrPort("192.168.1.255:47474")
	group := netip.MustParseAddrPort("239.255.47.47:47474")
	s := &probeSock{
		dests: []probeDest{
			{addr: here, via: ViaUnicast, nonce: answered},
			{addr: gone, via: ViaUnicast, nonce: refused},
			{addr: subnet, via: ViaBroadcast, nonce: waves},
			{addr: group, via: ViaMulticast, nonce: lost},
		},
		answered: map[[16]byte]bool{answered: true},
		failed:   map[netip.AddrPort]bool{gone: true},
	}
	silent := s.silent()
	got := make([]netip.AddrPort, len(silent))
	for i, d := range silent {
		got[i] = d.addr
	}
	if want := []netip.AddrPort{subnet, group}; !slices.Equal(got, want) {
		t.Errorf("asked again %v, want %v: the two that were sent and not answered", got, want)
	}
}

// TestTransmitSaysOnceWhatCouldNotBeSent: a socket that cannot send, as one
// bound to an address of a machine with several connections often cannot
// send to addresses that belong to its other ones, says so once, and
// remembers each place, so that none of them is asked again.
func TestTransmitSaysOnceWhatCouldNotBeSent(t *testing.T) {
	conn, err := net.ListenUDP("udp4", loopbackAddr(0))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close() // nothing goes out of it any more
	here := netip.MustParseAddr("127.0.0.1")
	s := &probeSock{conn: conn, local: here, failed: map[netip.AddrPort]bool{}}
	s.dests = []probeDest{
		{addr: netip.AddrPortFrom(here, uint16(unusedPort(t))), via: ViaUnicast},
		{addr: netip.MustParseAddrPort("127.0.0.2:47474"), via: ViaUnicast},
		{addr: netip.MustParseAddrPort("127.255.255.255:47474"), via: ViaBroadcast},
	}
	var logs logLines
	s.transmit(context.Background(), s.dests, [32]byte{}, logs.logf)

	if len(s.failed) != 3 {
		t.Errorf("remembered %d places it could not send to, want all 3: %v", len(s.failed), s.failed)
	}
	if said := logs.with("could not be sent"); len(said) != 1 || !strings.HasPrefix(said[0], "discover: 127.0.0.1: 3 of 3 probes could not be sent from here; the first would not go: ") {
		t.Errorf("one line for all of them is wanted; the log says %q", logs.lines)
	}
	s.answered = map[[16]byte]bool{}
	if silent := s.silent(); len(silent) != 0 {
		t.Errorf("%v would be asked again, want nothing: none of them could be sent", silent)
	}
}

// TestLoopbackOnly: what the prober of a test lists, the loopback and
// nothing else, so that no probe goes out of one of the machine's real
// interfaces.
func TestLoopbackOnly(t *testing.T) {
	ifs, err := LoopbackOnly()
	if err != nil {
		t.Fatal(err)
	}
	if len(ifs) == 0 {
		t.Skip("no loopback interface")
	}
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagLoopback == 0 {
			t.Errorf("%s is listed, and is not the loopback", ifi.Name)
		}
	}
}
