package discover

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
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
	from := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: DefaultPort}

	// announce delivers a reply that was sent ago ago to a probe that
	// reached the device by way of via.
	announce := func(via, id string, ago time.Duration, from *net.UDPAddr) {
		t.Helper()
		s.sent = time.Now().Add(-ago)
		run.add(mustAnnounce(t, Announce{Nonce: run.nonces.byVia[via], Device: testDevice(id)}), from, s)
	}
	announce(ViaUnicast, "aa", 5*time.Millisecond, from)
	announce(ViaBroadcast, "aa", 2*time.Millisecond, from) // the same device from the same address
	announce(ViaMulticast, "cc", 3*time.Millisecond, from)
	announce(ViaBroadcast, "bb", 4*time.Millisecond, from)
	announce(ViaUnicast, "aa", time.Millisecond, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: DefaultPort + 1})
	s.sent = time.Now().Add(-time.Millisecond)
	run.add(mustAnnounce(t, Announce{Device: testDevice("zz")}), from, s) // a reply to nobody's probe

	got := run.sorted()
	want := []struct {
		id     string
		source netip.AddrPort
		via    string
		rtt    time.Duration
	}{
		// One result per device and address, with the way it first
		// answered and its fastest round trip.
		{"nodekey:aa", netip.MustParseAddrPort("127.0.0.1:47474"), ViaUnicast, 2 * time.Millisecond},
		{"nodekey:aa", netip.MustParseAddrPort("127.0.0.1:47475"), ViaUnicast, time.Millisecond},
		{"nodekey:bb", netip.MustParseAddrPort("127.0.0.1:47474"), ViaBroadcast, 4 * time.Millisecond},
		{"nodekey:cc", netip.MustParseAddrPort("127.0.0.1:47474"), ViaMulticast, 3 * time.Millisecond},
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
			if d.nonce != n.byVia[d.via] {
				t.Errorf("%s: probe to %s carries another nonce than its kind", tc.name, d.addr)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: destinations = %v, want %v", tc.name, got, tc.want)
		}
	}
	if n := newNonces(); n.byVia[ViaUnicast] == n.byVia[ViaBroadcast] || n.byVia[ViaUnicast] == n.byVia[ViaMulticast] || n.byVia[ViaBroadcast] == n.byVia[ViaMulticast] {
		t.Fatal("two ways of reaching a device share a nonce")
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
