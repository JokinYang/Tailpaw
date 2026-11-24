package discover

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

// testLogf returns a logger that buffers output and dumps it when the test
// fails. With TAILPAW_TEST_LOGS=1 it also writes through immediately, which
// is the only way to see anything when a test dies from its own timeout.
func testLogf(t *testing.T, prefix string) func(format string, args ...any) {
	t.Helper()
	var mu sync.Mutex
	var buf bytes.Buffer
	always := os.Getenv("TAILPAW_TEST_LOGS") != ""
	t.Cleanup(func() {
		if !t.Failed() && !always {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		out := buf.String()
		if len(out) > 24000 {
			out = out[len(out)-24000:]
		}
		t.Logf("--- %s logs ---\n%s", prefix, out)
	})
	return func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		if always {
			fmt.Fprintf(os.Stderr, prefix+": "+format+"\n", args...)
		} else {
			fmt.Fprintf(&buf, format+"\n", args...)
		}
	}
}

// fakeIdentity is an agent that answers from fixed facts.
type fakeIdentity struct {
	dev      Device
	pairing  bool
	enrolled map[[32]byte]bool
}

func (f *fakeIdentity) Describe() Device          { return f.dev }
func (f *fakeIdentity) PairingOpen() bool         { return f.pairing }
func (f *fakeIdentity) Enrolled(fp [32]byte) bool { return f.enrolled[fp] }

// testDevice is a device with every field set, as an agent with an embedded
// relay would report itself.
func testDevice(id string) Device {
	return Device{
		ID:       "nodekey:" + id,
		Name:     "desk",
		OS:       "windows",
		Arch:     "amd64",
		Ver:      "0.1.0",
		SSH:      DefaultPort,
		DERP:     47475,
		STUN:     47475,
		DERPCert: "sha256-raw:" + strings.Repeat("ab", 32),
		HK:       "SHA256:" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)),
		LANMode:  LANModeBoth,
	}
}

// noInterfaces keeps a prober on loopback.
func noInterfaces() ([]net.Interface, error) { return nil, nil }

// testBind is the address the tests listen on. Windows delivers everything
// sent on loopback, broadcasts and multicast included, to a socket bound to
// 127.0.0.1, which keeps the tests off the real interfaces and the firewall's
// mind. Linux delivers those only to a socket bound to the wildcard address,
// as an agent is in production, so there the tests bind that.
func testBind() string {
	if runtime.GOOS == "windows" {
		return "127.0.0.1:0"
	}
	return ":0"
}

// listenLikeTests listens on testBind and returns the socket and its port.
func listenLikeTests(t *testing.T) (*net.UDPConn, int) {
	t.Helper()
	c, err := net.ListenUDP("udp4", mustUDPAddr(testBind()))
	if err != nil {
		t.Fatalf("listening on %s: %v", testBind(), err)
	}
	t.Cleanup(func() { c.Close() })
	return c, c.LocalAddr().(*net.UDPAddr).Port
}

// startResponder listens like the tests do and serves until the test ends.
// It returns the responder and the port.
func startResponder(t *testing.T, id Identity, mode Mode, opts ...ResponderOption) (*Responder, int) {
	t.Helper()
	r, err := NewResponder(id, mode, append([]ResponderOption{WithLogf(testLogf(t, "responder"))}, opts...)...)
	if err != nil {
		t.Fatalf("NewResponder: %v", err)
	}
	if err := r.Listen(testBind()); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	port := r.Addr().(*net.UDPAddr).Port

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		r.Close()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("Serve: %v", err)
		}
	})
	return r, port
}

// client is a UDP socket that plays the prober's part by hand.
func client(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listening for the client: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	if err := setBroadcast(c); err != nil {
		t.Fatalf("SO_BROADCAST: %v", err)
	}
	return c
}

func loopbackAddr(port int) *net.UDPAddr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
}

func sendTo(t *testing.T, c *net.UDPConn, b []byte, dst *net.UDPAddr) {
	t.Helper()
	if _, err := c.WriteToUDP(b, dst); err != nil {
		t.Fatalf("sending to %s: %v", dst, err)
	}
}

// readAnnounce waits for one datagram and parses it as an announce.
func readAnnounce(t *testing.T, c *net.UDPConn, wait time.Duration) (Announce, *net.UDPAddr, error) {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(wait)); err != nil {
		t.Fatalf("deadline: %v", err)
	}
	buf := make([]byte, readBuf)
	n, from, err := c.ReadFromUDP(buf)
	if err != nil {
		return Announce{}, nil, err
	}
	a, err := ParseAnnounce(buf[:n])
	return a, from, err
}

// expectSilence checks that nothing arrives within wait.
func expectSilence(t *testing.T, c *net.UDPConn, wait time.Duration) {
	t.Helper()
	a, from, err := readAnnounce(t, c, wait)
	if err == nil {
		t.Fatalf("got an announce from %s, want silence: %+v", from, a.Device)
	}
	if !isTimeout(err) {
		t.Fatalf("reading: %v", err)
	}
}

// loopbackInterface is this machine's loopback interface, the only real one
// these tests touch.
func loopbackInterface(t *testing.T) *net.Interface {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatalf("interfaces: %v", err)
	}
	for i := range ifs {
		if ifs[i].Flags&net.FlagLoopback != 0 {
			return &ifs[i]
		}
	}
	t.Skip("no loopback interface")
	return nil
}

// onlyLoopback lists the loopback interface and nothing else.
func onlyLoopback(t *testing.T) func() ([]net.Interface, error) {
	lo := loopbackInterface(t)
	return func() ([]net.Interface, error) { return []net.Interface{*lo}, nil }
}

// joinMulticast joins the group on lo from c.
func joinMulticast(t *testing.T, c *net.UDPConn, lo *net.Interface) {
	t.Helper()
	if err := ipv4.NewPacketConn(c).JoinGroup(lo, &net.UDPAddr{IP: net.IP(multicastGroup.AsSlice())}); err != nil {
		t.Fatalf("joining %s on %s: %v", MulticastGroup, lo.Name, err)
	}
}

// sendMulticast sends b to the group through lo.
func sendMulticast(t *testing.T, c *net.UDPConn, lo *net.Interface, port int, b []byte) {
	t.Helper()
	pc := ipv4.NewPacketConn(c)
	if err := pc.SetMulticastInterface(lo); err != nil {
		t.Fatalf("multicast interface %s: %v", lo.Name, err)
	}
	if _, err := pc.WriteTo(b, nil, &net.UDPAddr{IP: net.IP(multicastGroup.AsSlice()), Port: port}); err != nil {
		t.Fatalf("sending to %s: %v", MulticastGroup, err)
	}
}

// oneResult returns the result for the device id, failing unless there is
// exactly one with that id.
func oneResult(t *testing.T, results []Result, id string) Result {
	t.Helper()
	var found []Result
	for _, r := range results {
		if r.Device.ID == id {
			found = append(found, r)
		}
	}
	if len(found) != 1 {
		t.Fatalf("got %d results for %s, want 1; all results: %+v", len(found), id, results)
	}
	return found[0]
}
