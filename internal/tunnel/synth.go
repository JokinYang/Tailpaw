package tunnel

import (
	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
)

// SynthesizeAddr returns a tailcat address for the identity described by ci
// that reaches it through region instead of through the relay it was paired
// with. The keys and the pre-shared key are carried over unchanged; only the
// rendezvous relay changes.
//
// Tailpaw uses it to reach a paired device through the agent's embedded LAN
// relay when no public relay is reachable. Because the result embeds the
// whole region, a client using it never fetches a DERP map.
func SynthesizeAddr(ci tailcat.ConnInfo, region *tailcfg.DERPRegion) tailcat.Addr {
	ci.RegionID = 0
	ci.Region = []*tailcfg.DERPRegion{region}
	return ci.Addr()
}

// ParseAddr decodes a tailcat address into its connection info.
func ParseAddr(addr tailcat.Addr) (tailcat.ConnInfo, error) {
	return tailcat.ParseAddr(addr)
}
