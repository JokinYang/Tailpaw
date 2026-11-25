package mcp

import (
	"context"
	"net/netip"
	"reflect"
	"strconv"
	"testing"
	"time"

	"tailpaw/internal/client"
	"tailpaw/internal/discover"
	"tailpaw/internal/testutil"
)

// TestDiscoverDevicesIsPerDevice: a device that answered from several of
// its addresses is one entry, with where under addresses, the fastest
// first and each place once. One entry per answer, as it was, such a
// device looked like as many devices as it has connections.
func TestDiscoverDevicesIsPerDevice(t *testing.T) {
	b := newBench(t, testutil.Options{})
	real := testutil.Find(t, b.client, b.device).Result
	port := strconv.Itoa(int(real.Source.Port()))
	answer := func(ip string, rtt time.Duration) discover.Result {
		r := real
		r.Source, r.RTT, r.Via = netip.AddrPortFrom(netip.MustParseAddr(ip), real.Source.Port()), rtt, "broadcast"
		return r
	}
	heard := []discover.Result{
		answer("10.0.0.12", 3*time.Millisecond),
		answer("10.0.0.11", 1*time.Millisecond),
		answer("10.0.0.12", 2*time.Millisecond), // the same address again, faster
	}
	srv, err := start(Options{DataDir: b.dir, Version: "0.1.0-test"}, func(cfg *client.Config) {
		cfg.Probe = func(context.Context, [32]byte, []string) ([]discover.Result, error) { return heard, nil }
	})
	if err != nil {
		t.Fatal(err)
	}
	cs := run(t, srv).connect("")

	var found []discoveredView
	ask(t, cs, "discover_devices", nil).into(t, &found)
	want := []heardView{
		{Source: "10.0.0.11:" + port, Via: "broadcast", RTTMS: 1},
		{Source: "10.0.0.12:" + port, Via: "broadcast", RTTMS: 2},
	}
	if len(found) != 1 || found[0].Name != "bench-01" || found[0].ID == "" || !found[0].Enrolled || found[0].PairedAs == "" {
		t.Fatalf("discover_devices = %+v, want the one device", found)
	}
	if !reflect.DeepEqual(found[0].Addresses, want) {
		t.Errorf("addresses = %+v, want %+v", found[0].Addresses, want)
	}
}
