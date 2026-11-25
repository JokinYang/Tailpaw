package pairing

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/tailscale/tailcat"

	"tailpaw/internal/tunnel"
)

// A device can be reached through its relay and serve no SSH on the wire,
// and one that has not yet picked a public relay can still be paired on
// its own LAN: its pairing string then carries the address through its
// embedded relay.
func TestRelayOnlyAndLANFirst(t *testing.T) {
	k := tailcat.NewPrivateKey()
	lanRegion := tunnel.LANRegion(netip.MustParseAddr("127.0.0.1"), 47475, 47475, relayCert)
	relayOnly := Info{
		Name: "bench-pc", Addr: tunnel.SynthesizeAddr(k.Public, lanRegion), HostKey: hostKey(t),
		SSHPort: 0, DERPPort: 47475, STUNPort: 47475, DERPCert: relayCert,
	}
	if err := relayOnly.Validate(); err != nil {
		t.Fatalf("a device without direct SSH does not validate: %v", err)
	}
	got, err := Parse(Encode(relayOnly))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got != relayOnly {
		t.Errorf("Parse returned %+v, want %+v", got, relayOnly)
	}
	if !strings.Contains(Encode(relayOnly), "&p=0&") {
		t.Errorf("the direct port is not written as 0: %s", Redact(Encode(relayOnly)))
	}
}
