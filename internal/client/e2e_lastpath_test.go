package client_test

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"tailpaw/internal/client"
	"tailpaw/internal/registry"
	"tailpaw/internal/testutil"
)

// TestLastPathIsTheWinners is two routes that get through at nearly the
// same moment. The registry remembers the one the caller was given, and not
// the one that was thrown away.
func TestLastPathIsTheWinners(t *testing.T) {
	ctx, _ := within(t, 2*time.Minute)
	device := everyDevice(t)
	c := testutil.NewClient(t, device)
	code, _ := device.OpenPairing(true)
	d, err := c.PairLAN(ctx, testutil.Find(t, c, device), code, "laptop")
	if err != nil {
		t.Fatalf("pairing: %v", err)
	}

	// SSH over the LAN is far ahead of a tunnel on the loopback. It goes
	// through a forwarder that holds it back, for longer each time, until
	// it falls behind: the two finish together somewhere on the way.
	var hold atomic.Int64
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer in.Close()
				time.Sleep(time.Duration(hold.Load()))
				out, err := net.Dial("tcp", device.SSHAddr())
				if err != nil {
					return
				}
				defer out.Close()
				go func() {
					io.Copy(out, in) //nolint:errcheck // the test sees what comes of it
					out.Close()
				}()
				io.Copy(in, out) //nolint:errcheck
			}()
		}
	}()
	d.SSHPort = ln.Addr().(*net.TCPAddr).Port
	// With the public relay as the last route, no tunnel is held back.
	d.LastPath = registry.PathTunnelWAN

	won := map[registry.Path]int{}
	for i := range 60 {
		hold.Store(int64(time.Duration(i) * 500 * time.Microsecond))
		if err := c.StoreDevice(d); err != nil {
			t.Fatal(err)
		}
		s, err := c.Connect(ctx, "bench-01", client.ConnectOptions{Offline: true})
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		won[s.Path()]++
		s.Close()
		if d, _ := c.Device("bench-01"); d.LastPath != s.Path() {
			t.Errorf("with SSH held back %v: connected over %s, and the registry remembers %s", time.Duration(hold.Load()), s.Path(), d.LastPath)
		}
	}
	t.Logf("won: %v", won)
}
