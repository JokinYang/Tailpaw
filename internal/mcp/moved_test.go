package mcp

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"tailpaw/internal/client"
	"tailpaw/internal/discover"
	"tailpaw/internal/testutil"
)

// TestFindsTheDeviceAfterItsAddressChanged: the device turns up on another
// address while the server runs, as one does whose address was given out
// again or that changed network. The connection the server kept to the old
// address is dead, and the registry remembers that one alone. The next call
// now looks for the device on the LAN and connects where it is found, as
// the command line does. The server used to reach devices with discovery
// turned off, so that no call should pay for a probe, and a device that had
// moved stayed out of reach until the server was started again.
//
// The device stands on the IPv6 loopback for its other address, keeping its
// identity (the data directory) and its port: the same device, elsewhere.
// The loopback prober reaches loopback addresses of its own kind alone, so
// what the device announces from there is answered for it.
func TestFindsTheDeviceAfterItsAddressChanged(t *testing.T) {
	b := newBench(t, testutil.Options{})
	// What the device announces, taken while it is where it was.
	heard := testutil.Find(t, b.client, b.device).Result
	_, port, err := net.SplitHostPort(b.device.SSHAddr())
	if err != nil {
		t.Fatal(err)
	}
	elsewhere := netip.MustParseAddrPort(net.JoinHostPort("::1", port))
	if l, err := net.Listen("tcp", elsewhere.String()); err != nil {
		t.Skipf("this machine has no IPv6 loopback to stand for the device's other address: %v", err)
	} else {
		l.Close() //nolint:errcheck // it was only looked at
	}

	moved := false
	srv, err := start(Options{DataDir: b.dir, Version: "0.1.0-test"}, func(cfg *client.Config) {
		discoverPort := b.device.DiscoverPort()
		cfg.Probe = func(ctx context.Context, keyFP [32]byte, _ []string) ([]discover.Result, error) {
			if moved {
				return []discover.Result{{Device: heard.Device, Source: elsewhere, Via: discover.ViaUnicast, RTT: time.Millisecond}}, nil
			}
			return (&discover.Prober{Port: discoverPort, Interfaces: discover.LoopbackOnly}).Probe(ctx, keyFP)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	cs := run(t, srv).connect("")

	var info struct {
		Name string `json:"name"`
	}
	ask(t, cs, "device_info", map[string]any{"device": "bench-01"}).into(t, &info)

	// The device goes away, and comes back on another address with what
	// it was: its host key, its clients, its port.
	b.device.Stop()
	moved = true
	back := testutil.StartDevice(t, testutil.Options{DataDir: b.device.DataDir, SSH: true, SSHAt: elsewhere.String()})
	defer back.Stop()

	began := time.Now()
	ask(t, cs, "device_info", map[string]any{"device": "bench-01"}).into(t, &info)
	if info.Name != "bench-01" {
		t.Errorf("the device that answered is %q", info.Name)
	}
	t.Logf("the first call after the device moved took %v", time.Since(began).Round(time.Millisecond))

	// It was reached at the new address, which the registry knows first
	// from now on: a call right after goes straight there.
	var devices []deviceView
	ask(t, cs, "list_devices", nil).into(t, &devices)
	if len(devices) != 1 || len(devices[0].LANIPs) == 0 || devices[0].LANIPs[0] != "::1" {
		t.Errorf("where the device is known to be = %+v, want ::1 first", devices)
	}
	began = time.Now()
	ask(t, cs, "device_info", map[string]any{"device": "bench-01"}).into(t, &info)
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("a call right after took %v: the pooled connection should serve it", took.Round(time.Millisecond))
	}
}
