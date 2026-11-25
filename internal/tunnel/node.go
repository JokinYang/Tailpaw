package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"
)

// SSHPort is the tunnel port a device serves SSH on. Every tunnel leads
// to it, whichever relay carried the connection.
const SSHPort = 22

// loopback is the address a device's own LAN tunnel instance reaches its
// relay at, whatever the LAN address is.
var loopback = netip.MustParseAddr("127.0.0.1")

// Defaults for NodeOptions fields left at zero.
const (
	// DefaultRelayPort is the embedded relay's TCP and UDP port.
	DefaultRelayPort = 47475

	// wanRetryEvery is how soon the public relay instance is started
	// again after a failed start, which is what happens on a device with
	// no internet access.
	wanRetryEvery = 30 * time.Second
	// wanStartBudget bounds one attempt to start the public relay
	// instance. With a relay map cached and a region fixed it needs no
	// network at all; without them it fetches the map and measures the
	// regions, and a network that is not there must not hold up a
	// goroutine for longer than this.
	wanStartBudget = 5 * time.Second
)

// NodeOptions configure a Node.
type NodeOptions struct {
	// Identity is the device's tunnel identity. Required.
	Identity *Identity

	// DataDir is where the relay map is cached, so that a start without
	// internet access still has one. Empty keeps the map in memory only.
	DataDir string

	// RelayAddr and STUNAddr are the TCP and the UDP listen address of
	// the embedded LAN relay, "0.0.0.0:47475" for both. An empty
	// RelayAddr turns the relay off, and with it the LAN tunnel: the
	// device is then reachable only through the public relay.
	RelayAddr string
	STUNAddr  string

	// WAN makes the node serve through Tailscale's public relays as well,
	// which is what makes the device reachable from other networks. It
	// is started last and in the background: a device on a LAN without
	// internet access is still served by its LAN paths at once.
	WAN bool

	// DERPMapURL fetches the public relay map from elsewhere than
	// tailcat's own server, for a relay of one's own. It only matters
	// while the device has no region fixed yet, or with RegionID.
	DERPMapURL string

	// RegionID fixes the public relay region to the one with this ID
	// instead of the one the device picked for itself. The device then
	// has to reach the relay map, since the region is taken from it.
	RegionID int

	// DERPMap is the public relay map, in place of fetching one. Tests
	// use it to stay off the network.
	DERPMap *tailcfg.DERPMap

	// RetryEvery and StartBudget replace wanRetryEvery and
	// wanStartBudget. Tests use them.
	RetryEvery  time.Duration
	StartBudget time.Duration

	// ForgetAfter and AnnounceWait replace peerForget and
	// peerAnnounceWait, how long the servers keep a client node. Tests
	// use them.
	ForgetAfter  time.Duration
	AnnounceWait time.Duration

	// Logf receives diagnostics, which are many: the tunnel is a network
	// stack. Nil discards them.
	Logf logger.Logf
}

// Node is the device's side of the tunnel: the embedded LAN relay and the
// two tailcat servers that share the identity, one registered with that
// relay and one with the public relay. Both serve SSH on SSHPort, and
// which of them carried a connection is all that differs.
//
// A server keeps one path per client node key, and every Tailpaw client is
// a new node, so nothing here admits clients by node key: the pre-shared
// key in every tunnel is what admits them. What a server keeps of each is
// let go again some time after the client is done (see peers).
type Node struct {
	opts NodeOptions
	id   *Identity
	logf logger.Logf

	mu       sync.Mutex
	relay    *EmbeddedDERP
	lan      *tailcat.Server
	lanLn    net.Listener
	lanPeers *peers
	wan      *tailcat.Server
	wanLn    net.Listener
	wanPeers *peers
	wanErr   error // why the last attempt to start the public relay instance failed

	// wanChanged is closed and replaced whenever wanLn or wanErr changes,
	// so that a waiter for the public relay listener looks again.
	wanChanged chan struct{}
	ctx        context.Context
	cancel     context.CancelFunc
	closed     chan struct{}
	closeOnce  sync.Once
}

// Start brings up the LAN side of the node and returns once the relay and
// the LAN tunnel listen, leaving the public relay instance to the
// background (see NodeOptions.WAN). Close the node with Close; ctx is the
// parent of the background work and may be the agent's own.
func Start(ctx context.Context, opts NodeOptions) (*Node, error) {
	if opts.Identity == nil {
		return nil, errors.New("tunnel: NodeOptions.Identity is required")
	}
	logf := opts.Logf
	if logf == nil {
		logf = logger.Discard
	}
	if opts.StartBudget <= 0 {
		opts.StartBudget = wanStartBudget
	}
	if opts.RetryEvery <= 0 {
		opts.RetryEvery = wanRetryEvery
	}
	if (opts.RelayAddr == "") != (opts.STUNAddr == "") {
		return nil, errors.New("tunnel: RelayAddr and STUNAddr go together")
	}
	n := &Node{opts: opts, id: opts.Identity, logf: logf, wanChanged: make(chan struct{})}
	n.ctx, n.cancel = context.WithCancel(ctx)
	n.closed = make(chan struct{})

	started := false
	defer func() {
		if !started {
			n.Close() //nolint:errcheck // undoing a failed start
		}
	}()
	if opts.RelayAddr != "" {
		if err := n.startLAN(); err != nil {
			return nil, err
		}
	}
	if opts.WAN {
		go n.serveWAN()
	}
	started = true
	return n, nil
}

// startLAN starts the embedded relay, then the tailcat server that
// registers with it and listens for SSH.
func (n *Node) startLAN() error {
	cert, err := n.id.EnsureDERPCert()
	if err != nil {
		return err
	}
	relay, err := StartEmbeddedDERP(n.ctx, DERPConfig{
		DERPAddr: n.opts.RelayAddr, STUNAddr: n.opts.STUNAddr, Cert: cert, Logf: n.logf,
	})
	if err != nil {
		return err
	}
	// Over loopback, whatever the LAN address is.
	srv, p := n.newServer(relay.Region(loopback), "the LAN tunnel")
	if err := srv.Start(); err != nil {
		relay.Close() //nolint:errcheck // undoing a failed start
		return fmt.Errorf("tunnel: LAN tunnel: %w", err)
	}
	ln, err := srv.Listen(n.ctx, "tcp", fmt.Sprintf(":%d", SSHPort))
	if err != nil {
		srv.Close() //nolint:errcheck
		relay.Close()
		return fmt.Errorf("tunnel: LAN tunnel: %w", err)
	}
	n.mu.Lock()
	n.relay, n.lan, n.lanLn, n.lanPeers = relay, srv, p.listener(ln), p
	n.mu.Unlock()
	n.logf("tunnel: LAN relay on %s (STUN %d); LAN tunnel listening", relay.derpLn.Addr(), relay.STUNPort())
	return nil
}

// newServer is the tailcat server of one relay instance, with the identity
// and the pre-shared key, set to let go of its client nodes (see peers).
func (n *Node) newServer(region *tailcfg.DERPRegion, name string) (*tailcat.Server, *peers) {
	afterConnect, afterAnnounce := n.opts.ForgetAfter, n.opts.AnnounceWait
	if afterConnect <= 0 {
		afterConnect = peerForget
	}
	if afterAnnounce <= 0 {
		afterAnnounce = peerAnnounceWait
	}
	k := n.id.Key()
	srv := &tailcat.Server{
		Key:          k.Private,
		PresharedKey: k.Public.PresharedKey,
		Region:       region,
		Logf:         n.logf,
	}
	p := newPeers(srv, name, n.logf, afterConnect, afterAnnounce)
	srv.AllowClient = p.admit
	return srv, p
}

// serveWAN starts the public relay instance, and keeps trying until it is
// up. It ends when the node is closed.
func (n *Node) serveWAN() {
	for {
		err := n.startWAN()
		if err == nil {
			return
		}
		n.logf("tunnel: public relay instance not started: %v; retrying in %v", err, n.opts.RetryEvery)
		select {
		case <-n.closed:
			return
		case <-time.After(n.opts.RetryEvery):
		}
	}
}

// startWAN is one attempt at the public relay instance.
func (n *Node) startWAN() error {
	ctx, cancel := context.WithTimeout(n.ctx, n.opts.StartBudget)
	defer cancel()
	region, err := n.wanRegion(ctx)
	if err != nil {
		n.setWANFailed(err)
		return err
	}
	srv, p := n.newServer(region, "the public relay instance")
	if err := srv.Start(); err != nil {
		n.setWANFailed(err)
		return err
	}
	ln, err := srv.Listen(ctx, "tcp", fmt.Sprintf(":%d", SSHPort))
	if err != nil {
		srv.Close() //nolint:errcheck
		n.setWANFailed(err)
		return err
	}
	// The node may have been closed while this was starting; a listener
	// recorded after that would never be served or closed.
	n.mu.Lock()
	if n.ctx.Err() != nil {
		n.mu.Unlock()
		ln.Close()  //nolint:errcheck
		srv.Close() //nolint:errcheck
		return n.ctx.Err()
	}
	n.wan, n.wanLn, n.wanPeers, n.wanErr = srv, p.listener(ln), p, nil
	close(n.wanChanged)
	n.wanChanged = make(chan struct{})
	n.mu.Unlock()
	n.logf("tunnel: public relay instance on region %s (%s); listening", region.RegionCode, region.RegionName)
	return nil
}

// wanRegion is the region the public relay instance registers with: the
// one the identity fixed, unless the options name another.
func (n *Node) wanRegion(ctx context.Context) (*tailcfg.DERPRegion, error) {
	if n.opts.RegionID == 0 {
		if r := n.id.WANRegion(); r != nil {
			return r, nil
		}
	}
	dm := n.opts.DERPMap
	if dm == nil {
		var cache tailcat.DERPMapCache
		if n.opts.DataDir != "" {
			cache = tailcat.DERPMapCache(fileMapCache{path: filepath.Join(n.opts.DataDir, DERPMapFile)})
		}
		var err error
		dm, err = tailcat.FetchDERPMap(ctx, n.mapFetchOptions(cache)...)
		if err != nil {
			return nil, fmt.Errorf("fetching the relay map: %w", err)
		}
	}
	var region *tailcfg.DERPRegion
	switch {
	case n.opts.RegionID != 0:
		region = dm.Regions[tailcfg.DERPRegionID(n.opts.RegionID)]
		if region == nil {
			return nil, fmt.Errorf("the relay map has no region %d", n.opts.RegionID)
		}
	default:
		// The first start with internet access measures the regions and
		// keeps the nearest. Failing to measure any is no reason to stay
		// unreachable: any region works, some farther than others.
		best, err := tailcat.PickBestRegion(ctx, dm)
		if err != nil || best == 0 {
			n.logf("tunnel: could not measure the relay regions (%v); picking one at random", err)
			best = randomRegion(dm)
		}
		region = dm.Regions[best]
	}
	if region == nil {
		return nil, errors.New("the relay map has no region")
	}
	if err := n.id.SetWANRegion(region); err != nil {
		return nil, err
	}
	return n.id.WANRegion(), nil
}

// mapFetchOptions is how the public relay map is asked for.
//
// Both of what is optional here has to be left out, not passed empty. A
// URL of nothing is not "your own map" to tailcat but the address of
// nothing, and a device started with nothing but the defaults, which name
// no URL, could then never fetch a map, pick a region or come up through
// the public relays at all. And a nil cache is an option of no type, which
// tailcat refuses.
func (n *Node) mapFetchOptions(cache tailcat.DERPMapCache) []any {
	opts := []any{tailcat.ExpandForServer}
	if cache != nil {
		opts = append(opts, cache)
	}
	if n.opts.DERPMapURL != "" {
		opts = append(opts, tailcat.DERPMapURL(n.opts.DERPMapURL))
	}
	return opts
}

// setWANFailed records why the public relay instance is not up, and wakes
// whoever waits for it, to look at the error instead of the listener.
func (n *Node) setWANFailed(err error) {
	n.mu.Lock()
	n.wan, n.wanLn, n.wanErr = nil, nil, err
	close(n.wanChanged)
	n.wanChanged = make(chan struct{})
	n.mu.Unlock()
}

// LANListener is the listener for SSH connections that arrive through the
// LAN tunnel, to serve with the SSH server. It is nil while the device
// has no embedded relay.
func (n *Node) LANListener() net.Listener {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.lanLn
}

// ListenWAN waits for the public relay instance to listen and returns its
// listener for SSH connections. It returns ctx.Err() if ctx ends first,
// and an error saying so if the node is closed without one.
func (n *Node) ListenWAN(ctx context.Context) (net.Listener, error) {
	for {
		n.mu.Lock()
		ln, changed := n.wanLn, n.wanChanged
		n.mu.Unlock()
		if ln != nil {
			return ln, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-n.closed:
			return nil, errors.New("tunnel: the node is closed")
		case <-changed:
		}
	}
}

// WANError is why the public relay instance is not listening: the error of
// its last failed start, or nil if it never failed or is up.
func (n *Node) WANError() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.wanErr
}

// Status is what the node reports about itself, for device info, pairing
// strings and discovery announces.
type Status struct {
	// ID is the device's node public key as text, "nodekey:<hex>".
	ID string
	// WANAddr is the tailcat address through the public relay, empty
	// until the device has picked a region.
	WANAddr string
	// WANReady says the public relay instance has selected a relay. That
	// is what can be seen from the inside: a relay is selected once the
	// instance talks to it, which is not the same as a client elsewhere
	// reaching the device through it. Reachability is proven end to end
	// or not at all.
	WANReady bool
	// WANError is why the public relay instance is not up, when it is not.
	WANError string
	// LANAddr is the tailcat address through the embedded relay, as the
	// device itself reaches it over loopback. Empty with no relay.
	LANAddr string
	// LANReady says the LAN tunnel instance is registered with the
	// embedded relay.
	LANReady bool
	DERPPort int
	STUNPort int
	DERPCert string // hex SHA-256 of the relay's certificate, what clients pin
}

// Status reports the node's state right now.
func (n *Node) Status() Status {
	st := Status{ID: n.id.ID()}
	if addr, err := n.id.WANAddr(); err == nil {
		st.WANAddr = addr
		st.WANReady = n.wanRelaySelected()
	}
	if n.opts.WAN {
		if err := n.WANError(); err != nil {
			st.WANError = err.Error()
		}
	} else {
		st.WANError = "the public relay is turned off for this device"
	}
	n.mu.Lock()
	relay, lanSrv := n.relay, n.lan
	n.mu.Unlock()
	if relay != nil {
		st.DERPPort, st.STUNPort = relay.DERPPort(), relay.STUNPort()
		st.DERPCert = n.id.DERPCertHash()
		st.LANAddr = n.id.LANAddr(st.DERPPort, st.STUNPort)
		st.LANReady = lanSrv != nil && relay.srv.IsClientConnectedForTest(n.id.Key().Private.Public())
	}
	return st
}

// wanRelaySelected reports whether the public relay instance has a relay.
// It reads the instance's status only when WANAddr is set: before a region
// is fixed the instance has nothing to report.
func (n *Node) wanRelaySelected() bool {
	n.mu.Lock()
	srv := n.wan
	n.mu.Unlock()
	if srv == nil {
		return false
	}
	st := srv.Status()
	return st != nil && st.Self != nil && st.Self.Relay != ""
}

// RelayPorts are the embedded relay's TCP and UDP ports, or 0 and 0 with
// no relay.
func (n *Node) RelayPorts() (derp, stun int) {
	n.mu.Lock()
	relay := n.relay
	n.mu.Unlock()
	if relay == nil {
		return 0, 0
	}
	return relay.DERPPort(), relay.STUNPort()
}

// PeerKey is the node public key of the client a tunnel connection came
// from, as text. ok is false for a connection that no tunnel carried.
func (n *Node) PeerKey(c net.Conn) (nodeKey string, ok bool) {
	n.mu.Lock()
	servers := []*tailcat.Server{n.lan, n.wan}
	n.mu.Unlock()
	for _, srv := range servers {
		if srv == nil {
			continue
		}
		if k, known := srv.PeerKey(c.RemoteAddr()); known {
			return k.String(), true
		}
	}
	return "", false
}

// Close stops both instances and the relay, and ends every connection
// that came through them. It is safe to call more than once.
func (n *Node) Close() error {
	n.closeOnce.Do(func() {
		n.cancel()
		n.mu.Lock()
		relay, lan, lanLn, wan, wanLn := n.relay, n.lan, n.lanLn, n.wan, n.wanLn
		lanPeers, wanPeers := n.lanPeers, n.wanPeers
		n.relay, n.lan, n.lanLn, n.wan, n.wanLn = nil, nil, nil, nil, nil
		n.lanPeers, n.wanPeers = nil, nil
		// Replaced rather than only closed: a start that is still running
		// records its failure after this, and closes this channel itself.
		close(n.wanChanged)
		n.wanChanged = make(chan struct{})
		n.mu.Unlock()
		// Before the servers: a node let go of now would be dropped from a
		// server that is closing all the same, and with connections of it
		// still open.
		if lanPeers != nil {
			lanPeers.stop()
		}
		if wanPeers != nil {
			wanPeers.stop()
		}
		if lanLn != nil {
			lanLn.Close() //nolint:errcheck // stopping
		}
		if wanLn != nil {
			wanLn.Close() //nolint:errcheck
		}
		if lan != nil {
			lan.Close() //nolint:errcheck
		}
		if wan != nil {
			wan.Close() //nolint:errcheck
		}
		if relay != nil {
			relay.Close() //nolint:errcheck
		}
		close(n.closed)
	})
	return nil
}

// randomRegion picks any region of dm, for a device that could not
// measure them.
func randomRegion(dm *tailcfg.DERPMap) tailcfg.DERPRegionID {
	for id := range dm.Regions {
		return id
	}
	return 0
}
