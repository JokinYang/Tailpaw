package cli

import (
	"context"
	"strings"
	"testing"

	"tailpaw/internal/client"
	"tailpaw/internal/testutil"
)

// TestDeviceWithNoAddressOnTheLANYet is a device added by its pairing
// string before this tool has any address for it on the LAN. The registry
// has it, with a route to it through the public relays and nothing else:
// asked for the LAN routes only, there is nothing to race. That used to
// be read as an answer that never came, a nil error taken apart, and the
// process went with a Go stack instead of a result.
func TestDeviceWithNoAddressOnTheLANYet(t *testing.T) {
	// A device not to be found on the LAN: it answers no probe.
	device := testutil.StartDevice(t, testutil.Options{Name: "bench-01", SSH: true, Relay: true, WANRelay: true})
	h := newHarness(t, device)

	var added reach
	h.execute(context.Background(), []string{"--json", "--offline"}, []string{"add", device.PairingString()}).into(t, &added)
	if added.Reachable || added.Route != "" || !strings.Contains(added.ReachError, "cannot reach") {
		t.Errorf("--offline add = %+v; want the device paired and not reached", added)
	}
	for _, flags := range [][]string{{"--offline"}, {"--path", "lan-direct"}, {"--path", "tunnel-lan"}, {"--offline", "--no-discover"}} {
		for _, args := range [][]string{{"ping", "bench-01"}, {"info", "bench-01"}, {"exec", "bench-01", "--", "echo nothing"}} {
			out := h.execute(context.Background(), append([]string{"--json"}, flags...), args)
			if out.e == nil || out.e.Code != client.ErrUnreachable {
				t.Errorf("%v %v = %+v; want %v", flags, args, out.e, client.ErrUnreachable)
			}
		}
	}
	// With every route allowed it is reached, through the public relays.
	if out := h.json("ping", "bench-01"); out.e != nil {
		t.Errorf("ping with every route allowed: %+v", out.e)
	}
}
