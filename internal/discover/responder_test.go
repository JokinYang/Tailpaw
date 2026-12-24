package discover

import (
	"bytes"
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// probeAndRead sends one probe to port from c and returns the announce.
func probeAndRead(t *testing.T, c *net.UDPConn, port int, fp [32]byte) Announce {
	t.Helper()
	nonce := NewNonce()
	sendTo(t, c, MarshalProbe(Probe{Nonce: nonce, KeyFP: fp}), loopbackAddr(port))
	a, from, err := readAnnounce(t, c, 3*time.Second)
	if err != nil {
		t.Fatalf("no announce: %v", err)
	}
	if a.Nonce != nonce {
		t.Fatalf("nonce %x was answered with %x", nonce, a.Nonce)
	}
	if want := net.JoinHostPort("127.0.0.1", strconv.Itoa(port)); from.String() != want {
		t.Fatalf("announce came from %s, want it from the listening socket %s", from, want)
	}
	return a
}

// quiet is how long the tests wait to be sure nothing is answered; a slow
// machine only makes answers later, never more.
const quiet = 200 * time.Millisecond

func TestResponderAnswersProbes(t *testing.T) {
	enrolled := [32]byte{1}
	id := &fakeIdentity{dev: testDevice("aa"), pairing: true, enrolled: map[[32]byte]bool{enrolled: true}}
	_, port := startResponder(t, id, ModeOpen)

	c := client(t)
	for _, tc := range []struct {
		name  string
		fp    [32]byte
		known bool
	}{
		{"enrolled key", enrolled, true},
		{"unknown key", [32]byte{2}, false},
		{"no key", [32]byte{}, false},
	} {
		a := probeAndRead(t, c, port, tc.fp)
		want := testDevice("aa")
		want.Known, want.Pairing = tc.known, true
		if a.Device != want {
			t.Errorf("%s: device = %+v, want %+v", tc.name, a.Device, want)
		}
	}
}

func TestResponderIgnoresMalformed(t *testing.T) {
	_, port := startResponder(t, &fakeIdentity{dev: testDevice("aa")}, ModeOpen)
	c := client(t)
	nonce := NewNonce()
	probe := MarshalProbe(Probe{Nonce: nonce})
	otherVersion := bytes.Clone(probe)
	otherVersion[8] = 2
	announce, err := MarshalAnnounce(Announce{Nonce: nonce, Device: testDevice("bb")})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{
		{},
		[]byte("garbage"),
		[]byte(magic), // the magic and nothing else
		probe[:len(probe)-1],
		append(bytes.Clone(probe), 0),
		otherVersion,
		announce,
	} {
		sendTo(t, c, b, loopbackAddr(port))
	}
	expectSilence(t, c, quiet)

	// Still serving: the next probe is answered.
	probeAndRead(t, c, port, [32]byte{})
}

func TestResponderOff(t *testing.T) {
	_, port := startResponder(t, &fakeIdentity{dev: testDevice("aa")}, ModeOff)
	c := client(t)
	for range 3 {
		sendTo(t, c, MarshalProbe(Probe{Nonce: NewNonce()}), loopbackAddr(port))
	}
	expectSilence(t, c, quiet)
}

func TestResponderRateLimit(t *testing.T) {
	_, port := startResponder(t, &fakeIdentity{dev: testDevice("aa")}, ModeOpen, WithRateLimit(1, 2))
	c := client(t)
	probe := func() []byte { return MarshalProbe(Probe{Nonce: NewNonce()}) }

	// The burst is answered.
	sendTo(t, c, probe(), loopbackAddr(port))
	if _, _, err := readAnnounce(t, c, 3*time.Second); err != nil {
		t.Fatalf("first probe: %v", err)
	}
	sendTo(t, c, probe(), loopbackAddr(port))
	if _, _, err := readAnnounce(t, c, 3*time.Second); err != nil {
		t.Fatalf("second probe: %v", err)
	}

	// The third has no token until a second has passed since the second.
	sendTo(t, c, probe(), loopbackAddr(port))
	expectSilence(t, c, quiet)
	time.Sleep(time.Second - quiet + 100*time.Millisecond)
	probeAndRead(t, c, port, [32]byte{})
}

func TestResponderHidden(t *testing.T) {
	lo := loopbackInterface(t)
	delivery := loopbackDelivery()
	for _, mode := range []Mode{ModeOpen, ModeHidden} {
		t.Run(string(mode), func(t *testing.T) {
			// Open joins multicast, hidden does not: the responder's own
			// rule, so that is how each is started.
			var opts []ResponderOption
			if mode == ModeOpen {
				opts = append(opts, WithMulticast(), WithInterfaces(onlyLoopback(t)))
			}
			_, port := startResponder(t, &fakeIdentity{dev: testDevice("aa")}, mode, opts...)
			c := client(t)
			joinMulticast(t, c, lo)

			cases := []struct {
				name string
				send func(port int, probe []byte)
				want bool
			}{
				{"a probe to the device's own address", func(port int, p []byte) {
					sendTo(t, c, p, loopbackAddr(port))
				}, true},
				{"a limited broadcast", func(port int, p []byte) {
					if delivery.noLimited {
						return // nothing to send, and no answer to come
					}
					sendTo(t, c, p, &net.UDPAddr{IP: net.IPv4(255, 255, 255, 255), Port: port})
				}, mode == ModeOpen && delivery.limited},
				{"the loopback network's broadcast address", func(port int, p []byte) {
					sendTo(t, c, p, &net.UDPAddr{IP: net.IPv4(127, 255, 255, 255), Port: port})
				}, mode == ModeOpen && delivery.directed},
				{"a probe to another loopback address of this machine", func(port int, p []byte) {
					sendTo(t, c, p, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: port})
				}, delivery.alias},
				{"a multicast", func(port int, p []byte) {
					sendMulticast(t, c, lo, port, p)
				}, mode == ModeOpen},
			}
			for _, tc := range cases {
				nonce := NewNonce()
				tc.send(port, MarshalProbe(Probe{Nonce: nonce}))
				wait := time.Second // an answer may be slow; silence is settled in a moment
				if !tc.want {
					wait = quiet
				}
				a, _, err := readAnnounce(t, c, wait)
				switch {
				case err == nil && !tc.want:
					t.Errorf("%s was answered (%+v), want silence", tc.name, a.Device)
				case err == nil && a.Nonce != nonce:
					t.Errorf("%s was answered with nonce %x, want the probe's %x", tc.name, a.Nonce, nonce)
				case err != nil && tc.want:
					t.Errorf("%s got no answer: %v", tc.name, err)
				case err != nil && !isTimeout(err):
					t.Errorf("%s: reading: %v", tc.name, err)
				}
			}
		})
	}
}

func TestResponderTruncatesName(t *testing.T) {
	id := &fakeIdentity{dev: testDevice("aa")}
	id.dev.Name = strings.Repeat("很长的名字-", 300)
	_, port := startResponder(t, id, ModeOpen)

	a := probeAndRead(t, client(t), port, [32]byte{})
	if a.Device.Name == "" || !strings.HasPrefix(id.dev.Name, a.Device.Name) {
		t.Fatalf("name %q is not a prefix of the original", a.Device.Name)
	}
	if a.Device.Name == id.dev.Name {
		t.Fatal("a name far over the limit was sent whole")
	}
	// One more character would not have fit, and what was sent does.
	a.Device.Name += string([]rune(id.dev.Name[len(a.Device.Name):])[0])
	if b, err := MarshalAnnounce(a); err == nil {
		t.Fatalf("a longer name would have fit in %d bytes", len(b))
	}
}

func TestResponderLifecycle(t *testing.T) {
	id := &fakeIdentity{dev: testDevice("aa")}
	if _, err := NewResponder(nil, ModeOpen); err == nil {
		t.Error("NewResponder accepted a nil Identity")
	}
	if _, err := NewResponder(id, "stealth"); err == nil {
		t.Error("NewResponder accepted an unknown mode")
	}
	for _, limit := range [][2]any{{0.0, 1}, {-1.0, 1}, {math.NaN(), 1}, {math.Inf(1), 1}, {5.0, 0}, {5.0, -1}} {
		perSecond, burst := limit[0].(float64), limit[1].(int)
		if _, err := NewResponder(id, ModeOpen, WithRateLimit(perSecond, burst)); err == nil {
			t.Errorf("NewResponder accepted a rate limit of %v a second in bursts of %d", perSecond, burst)
		}
	}
	if _, err := NewResponder(id, ModeOpen, WithRateLimit(5, 1)); err != nil {
		t.Errorf("NewResponder refused a sane rate limit: %v", err)
	}

	r, err := NewResponder(id, ModeOpen, WithLogf(testLogf(t, "responder")))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := r.Serve(ctx); err == nil {
		t.Fatal("Serve before Listen succeeded")
	}
	if r.Addr() != nil {
		t.Fatal("Addr is set before Listen")
	}
	if err := r.Listen("127.0.0.1:0"); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	port := r.Addr().(*net.UDPAddr).Port
	if err := r.Listen("127.0.0.1:0"); err == nil {
		t.Fatal("a second Listen succeeded")
	}

	// Serving: a probe is answered, and a second Serve is refused.
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx) }()
	probeAndRead(t, client(t), port, [32]byte{})
	if err := r.Serve(ctx); err == nil {
		t.Fatal("a second Serve succeeded")
	}

	// ctx ending closes the socket and is what Serve reports.
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Serve after its ctx ended: %v, want context.Canceled", err)
	}
	if r.Addr() != nil {
		t.Fatal("the socket survived the end of Serve")
	}

	// Listening again serves again, and Close is the clean way to stop.
	if err := r.Listen("127.0.0.1:0"); err != nil {
		t.Fatalf("Listen again: %v", err)
	}
	port = r.Addr().(*net.UDPAddr).Port
	done = make(chan error, 1)
	go func() { done <- r.Serve(context.Background()) }()
	probeAndRead(t, client(t), port, [32]byte{})
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Serve after Close: %v, want nil", err)
	}
	if err := r.Serve(context.Background()); err == nil {
		t.Fatal("Serve after Close succeeded without a Listen")
	}
	if err := r.Close(); err != nil {
		t.Fatalf("a second Close: %v", err)
	}
}

func TestToUnicast(t *testing.T) {
	r, err := NewResponder(&fakeIdentity{dev: testDevice("aa")}, ModeHidden)
	if err != nil {
		t.Fatal(err)
	}
	// The machine's addresses, as far as this responder knows: loopback
	// in its usual /8 and a LAN address in a /24.
	r.own.addrs = map[netip.Addr]struct{}{
		netip.MustParseAddr("127.0.0.1"):   {},
		netip.MustParseAddr("192.168.1.5"): {},
	}
	r.own.nets = map[netip.Addr]struct{}{
		netip.MustParseAddr("127.255.255.255"): {},
		netip.MustParseAddr("192.168.1.255"):   {},
	}
	r.own.at = time.Now()

	for _, tc := range []struct {
		dst  string
		want bool
	}{
		{"127.0.0.1", true},
		{"192.168.1.5", true},
		{"127.0.1.1", true}, // a loopback address no interface lists, as a Debian hostname resolves to
		{"192.168.1.255", false},
		{"127.255.255.255", false},
		{"255.255.255.255", false},
		{"0.0.0.0", false},
		{"239.255.47.47", false},
		{"10.1.2.3", false}, // somebody else's address
	} {
		if got := r.toUnicast(netip.MustParseAddr(tc.dst)); got != tc.want {
			t.Errorf("toUnicast(%s) = %v, want %v", tc.dst, got, tc.want)
		}
	}
	// Where the system does not say where a probe was sent to, everything
	// counts as unicast.
	if !r.toUnicast(netip.Addr{}) {
		t.Error("an unknown destination was not treated as unicast")
	}
}

type loopbackDeliveryResult struct {
	noLimited bool // the system does not send to 255.255.255.255 from loopback: macOS
	limited   bool // 255.255.255.255
	directed  bool // 127.255.255.255
	alias     bool // 127.0.0.2: a loopback address other than the one bound
}

// loopbackDelivery measures, once, which datagrams sent on loopback reach a
// socket bound the way the tests bind them: broadcasts, and one addressed to
// a loopback address other than the one the socket is bound to. Windows
// delivers the broadcasts to a socket bound to 127.0.0.1 but nothing
// addressed elsewhere. Linux delivers none of them to such a socket, and
// all of them to a wildcard-bound one, which is what the tests bind there.
var loopbackDelivery = sync.OnceValue(func() (d loopbackDeliveryResult) {
	recv, err := net.ListenUDP("udp4", mustUDPAddr(testBind()))
	if err != nil {
		return
	}
	defer recv.Close()
	sender, err := net.ListenUDP("udp4", loopbackAddr(0))
	if err != nil {
		return
	}
	defer sender.Close()
	if setBroadcast(sender) != nil {
		return
	}
	port := recv.LocalAddr().(*net.UDPAddr).Port
	if _, err := sender.WriteToUDP([]byte("x"), &net.UDPAddr{IP: net.IPv4(255, 255, 255, 255), Port: 9}); err != nil {
		d.noLimited = true
	}
	arrives := func(ip net.IP) bool {
		if _, err := sender.WriteToUDP([]byte("x"), &net.UDPAddr{IP: ip, Port: port}); err != nil {
			return false
		}
		recv.SetReadDeadline(time.Now().Add(quiet))
		_, _, err := recv.ReadFromUDP(make([]byte, 16))
		return err == nil
	}
	d.limited = arrives(net.IPv4(255, 255, 255, 255))
	d.directed = arrives(net.IPv4(127, 255, 255, 255))
	d.alias = arrives(net.IPv4(127, 0, 0, 2))
	return d
})

func mustUDPAddr(s string) *net.UDPAddr {
	ua, err := net.ResolveUDPAddr("udp4", s)
	if err != nil {
		panic(err)
	}
	return ua
}

// TestReadsReportDestination checks what the responder's socket learns about
// where a datagram was sent to, which is what ModeHidden rests on.
func TestReadsReportDestination(t *testing.T) {
	lo := loopbackInterface(t)
	c, port := listenLikeTests(t)
	d := newDstConn(c)
	if !d.knowsDst() {
		if runtime.GOOS == "windows" || runtime.GOOS == "linux" {
			t.Fatal("this system does not report where a datagram was sent to")
		}
		t.Skip("this system does not report where a datagram was sent to")
	}
	sender := client(t)

	// read receives one datagram and reports where it was sent to; ok is
	// false when none arrives.
	read := func() (dst netip.Addr, ok bool) {
		t.Helper()
		if err := d.setReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			t.Fatalf("deadline: %v", err)
		}
		n, src, dst, err := d.readFrom(make([]byte, readBuf))
		if err != nil {
			if !isTimeout(err) {
				t.Fatalf("reading: %v", err)
			}
			return netip.Addr{}, false
		}
		if n == 0 || src == nil || src.IP.String() != "127.0.0.1" {
			t.Fatalf("read %d bytes from %v", n, src)
		}
		return dst, true
	}

	// check sends a datagram the way send does and, when it arrives (which
	// the delivery measurement predicts), compares where it was sent to.
	check := func(name string, want netip.Addr, delivered bool, send func()) {
		t.Helper()
		send()
		dst, ok := read()
		t.Logf("%s: arrived=%v, destination=%v", name, ok, dst)
		if ok != delivered {
			t.Errorf("%s: arrived=%v, but the delivery measurement says %v", name, ok, delivered)
		}
		if ok && dst != want {
			t.Errorf("%s: destination = %v, want %v", name, dst, want)
		}
	}
	joinMulticast(t, c, lo)

	check("unicast", netip.MustParseAddr("127.0.0.1"), true, func() {
		sendTo(t, sender, []byte("u"), loopbackAddr(port))
	})
	delivery := loopbackDelivery()
	if !delivery.noLimited {
		check("limited broadcast", limitedBroadcast, delivery.limited, func() {
			sendTo(t, sender, []byte("b"), &net.UDPAddr{IP: net.IPv4(255, 255, 255, 255), Port: port})
		})
	}
	check("the loopback network's broadcast address", netip.MustParseAddr("127.255.255.255"), delivery.directed, func() {
		sendTo(t, sender, []byte("d"), &net.UDPAddr{IP: net.IPv4(127, 255, 255, 255), Port: port})
	})
	check("multicast", multicastGroup, true, func() {
		sendMulticast(t, sender, lo, port, []byte("m"))
	})
}
