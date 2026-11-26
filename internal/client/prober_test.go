package client

import (
	"net"
	"slices"
	"testing"
	"time"

	"tailpaw/internal/discover"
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

	// The interfaces it probes from are the configuration's, and by default
	// all of them. A test names the loopback alone: a probe from a real
	// interface is a broadcast on that network, and on Windows a firewall
	// prompt for whoever runs the test (measured: two prompts answered one
	// evening left four rules behind).
	c := &Client{cfg: Config{DiscoverInterfaces: discover.LoopbackOnly}}
	p := newProber(c, nil)
	ifs, err := p.Interfaces()
	if err != nil || len(ifs) == 0 {
		t.Fatalf("the interfaces the prober was told: %v, %v", ifs, err)
	}
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagLoopback == 0 {
			t.Errorf("told to probe from the loopback alone, the prober would use %s", ifi.Name)
		}
	}
	if p := newProber(&Client{}, nil); p.Interfaces != nil {
		t.Error("with nothing told, the prober was given a list of interfaces")
	}
}
