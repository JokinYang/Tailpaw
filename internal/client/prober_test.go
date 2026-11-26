package client

import (
	"slices"
	"testing"
	"time"
)

// TestProberIsAskedForMulticastOnlyWhenAsked: the prober sends to the
// multicast group only when a discovery is asked for it, and takes the rest
// from the client's configuration. The agent's side has had --multicast
// since the discovery protocol was written; nothing on the local side could
// ask for it, so no probe ever went to the group.
func TestProberIsAskedForMulticastOnlyWhenAsked(t *testing.T) {
	for _, want := range []bool{false, true} {
		c := &Client{cfg: Config{DiscoverPort: 47499, DiscoverTimeout: time.Second, DiscoverMulticast: want}}
		p := newProber(c, []string{"10.0.0.9:47474"})
		if p.Multicast != want {
			t.Errorf("asked for multicast %v: the prober was asked for %v", want, p.Multicast)
		}
		if p.Port != 47499 || p.Timeout != time.Second || !slices.Equal(p.Hints, []string{"10.0.0.9:47474"}) {
			t.Errorf("the prober is not built from the configuration: port %d, timeout %v, hints %v", p.Port, p.Timeout, p.Hints)
		}
	}
}
