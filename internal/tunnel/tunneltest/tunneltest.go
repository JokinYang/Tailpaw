// Package tunneltest keeps tests that link the tunnel off the real network.
//
// The test binary links tailscale.com features that probe the real network
// whenever a tunnel starts: the portmapper questions the default gateway
// with UPnP/NAT-PMP/PCP, and captive-portal detection makes HTTP requests.
// Both slow every start down and make it depend on the network the machine
// is on. A test package that creates a tunnel puts this in its TestMain:
//
//	func TestMain(m *testing.M) { tunneltest.Main(m) }
//
// Adapted from tailcat's tailcat_test.go.
// Copyright (c) Tailscale Inc & contributors, BSD-3-Clause.
package tunneltest

import (
	"context"
	"os"
	"testing"

	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"

	_ "tailpaw/internal/testenv" // the shells tests start leave the user's own alone
)

// Main is a TestMain body for a package whose tests create tunnels.
func Main(m *testing.M) {
	Hermetic()
	os.Exit(m.Run())
}

// Hermetic keeps the real network out of whatever this process does with
// a tunnel: Main does this first, and so does a test binary that is
// started again as a program under test, an agent started by
// `tailpaw agent start`, which has no tests to run.
func Hermetic() {
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(ctx context.Context, c *netcheck.Client, dm *tailcfg.DERPMap, preferredDERP tailcfg.DERPRegionID, setCaptivePortal func(bool)) (done <-chan struct{}, stop func()) {
		return syncs.ClosedChan(), func() {}
	})
}
