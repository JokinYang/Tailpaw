package discover

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

func spikeEnabled(t *testing.T, why string) {
	t.Helper()
	if os.Getenv("TAILPAW_SPIKE") == "" {
		t.Skipf("set TAILPAW_SPIKE=1: %s", why)
	}
}

// TestRealInterfaces is a measurement, not a check of the package: it runs
// a prober on this machine's real interfaces, against a bare listener and
// against open and hidden responders, and logs what happened. It binds every
// address and sends broadcasts on every network, which on Windows brings up
// the firewall prompt the first time, so it only runs on request.
//
// One machine can only show so much. A responder here hears its own
// broadcasts, which another machine may not, since a Wi-Fi driver or an
// access point may drop them. What it does show is which addresses could be
// bound, which sent datagrams came back on which address, whether
// "<hostname>" and "<hostname>.local" resolve here, and that hidden mode is
// reached by nothing but an address of its own.
func TestRealInterfaces(t *testing.T) {
	spikeEnabled(t, "binds every address and broadcasts on every network")
	logger := func(name string) func(string, ...any) {
		return func(format string, args ...any) { t.Logf("%s: %s", name, fmt.Sprintf(format, args...)) }
	}

	// What the machine looks like to a prober.
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for i := range ifs {
		if ifs[i].Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := ifs[i].Addrs()
		t.Logf("interface %-40s %s %v", ifs[i].Name, ifs[i].Flags, addrs)
	}
	hostname, _ := os.Hostname()

	probe := func(name string, port int) []Result {
		p := &Prober{
			Port:      port,
			Timeout:   2 * time.Second,
			Multicast: true,
			Hints:     []string{hostname, hostname + ".local"},
			Logf:      logger(name + " prober"),
		}
		started := time.Now()
		results, err := p.Probe(context.Background(), [32]byte{})
		t.Logf("%s: probing port %d took %v: %v", name, port, time.Since(started), err)
		for _, r := range results {
			t.Logf("%s:   %s at %s via %s in %v (pairing=%v known=%v lan_mode=%s)",
				name, r.Device.ID, r.Source, r.Via, r.RTT.Round(time.Microsecond), r.Device.Pairing, r.Device.Known, r.Device.LANMode)
		}
		return results
	}

	// A bare listener on every address, joined on every interface it can
	// be, that says where each probe arrived. It answers nothing, so this
	// shows what came back at all.
	listener, err := net.ListenUDP("udp4", mustUDPAddr(":0"))
	if err != nil {
		t.Fatalf("listening: %v", err)
	}
	d := newDstConn(listener)
	var mu sync.Mutex
	var arrived []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, readBuf)
		for {
			n, src, dst, err := d.readFrom(buf)
			if err != nil {
				return
			}
			what := "not a probe"
			if p, err := ParseProbe(buf[:n]); err == nil {
				what = fmt.Sprintf("probe with key fingerprint %x", p.KeyFP[:4])
			}
			mu.Lock()
			arrived = append(arrived, fmt.Sprintf("to %s from %s: %s", dst, src, what))
			mu.Unlock()
		}
	}()
	for i := range ifs {
		if ifs[i].Flags&net.FlagUp != 0 && hasIPv4(&ifs[i]) {
			if err := ipv4.NewPacketConn(listener).JoinGroup(&ifs[i], &net.UDPAddr{IP: net.IP(multicastGroup.AsSlice())}); err != nil {
				t.Logf("listener: joining %s on %s: %v", MulticastGroup, ifs[i].Name, err)
			}
		}
	}
	listenerPort := listener.LocalAddr().(*net.UDPAddr).Port
	t.Logf("listener on port %d; reads report the destination: %v", listenerPort, d.knowsDst())
	probe("listener", listenerPort)
	listener.Close()
	<-done
	mu.Lock()
	for _, line := range arrived {
		t.Logf("listener: %s", line)
	}
	if len(arrived) == 0 {
		t.Logf("listener: no probe arrived")
	}
	mu.Unlock()

	// The responders.
	serve := func(r *Responder) int {
		if err := r.Listen(":0"); err != nil {
			t.Fatalf("Listen: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		served := make(chan error, 1)
		go func() { served <- r.Serve(ctx) }()
		t.Cleanup(func() {
			cancel()
			r.Close()
			if err := <-served; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Serve: %v", err)
			}
		})
		return r.Addr().(*net.UDPAddr).Port
	}
	open, err := NewResponder(&fakeIdentity{dev: testDevice("open")}, ModeOpen, WithLogf(logger("open responder")), WithMulticast())
	if err != nil {
		t.Fatal(err)
	}
	hidden, err := NewResponder(&fakeIdentity{dev: testDevice("hidden")}, ModeHidden, WithLogf(logger("hidden responder")))
	if err != nil {
		t.Fatal(err)
	}
	probe("open", serve(open))
	probe("hidden", serve(hidden))
}
