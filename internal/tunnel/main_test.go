package tunnel

import (
	"context"
	"os"
	"testing"

	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
)

// TestMain keeps the tests hermetic, the same way tailcat's own tests do.
//
// The test binary links tailscale.com features that the released tailcat
// binary omits, and untagged builds of them probe the real network during
// every netcheck: the portmapper queries the default gateway with
// UPnP/NAT-PMP/PCP and captive-portal detection makes HTTP requests. Both
// block netcheck's report, and everything in this package runs on loopback
// and must not depend on either.
//
// Adapted from tailcat's tailcat_test.go.
// Copyright (c) Tailscale Inc & contributors, BSD-3-Clause.
func TestMain(m *testing.M) {
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(ctx context.Context, c *netcheck.Client, dm *tailcfg.DERPMap, preferredDERP tailcfg.DERPRegionID, setCaptivePortal func(bool)) (done <-chan struct{}, stop func()) {
		return syncs.ClosedChan(), func() {}
	})
	os.Exit(m.Run())
}
