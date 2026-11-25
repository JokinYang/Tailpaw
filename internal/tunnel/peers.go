package tunnel

import (
	"net"
	"sync"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// Defaults for how long a server keeps a client node; see peers.
const (
	// peerForget is how long a server keeps a client node after its
	// last connection through it ended. Not at once: the tunnel's TCP
	// stack lives in this process, and a connection that just closed
	// still has its FIN to send, or its TIME-WAIT to sit out, which is
	// five seconds in tailcat. Both need the peer.
	peerForget = 10 * time.Second

	// peerAnnounceWait is how long a server keeps a client node that
	// announced itself and has opened no connection. A route has up to
	// fifteen seconds end to end, and announcing alone may take ten of
	// them when packets are lost, so a client this far into its attempt
	// may still be on its way. A route that lost a race to another
	// announces and never connects at all: it is forgotten after this.
	peerAnnounceWait = 30 * time.Second
)

// peers forgets each client node of one server some time after it stopped
// having anything to do there.
//
// tailcat keeps a client from its first meow until DisconnectClient, and
// nothing else ever removes it. Every Tailpaw client is a new node, so
// without this a device keeps one peer and two goroutines for every tunnel
// connection it ever served; and since tailcat finds a packet's peer by
// walking its clients, every packet costs more as they pile up.
//
// Two things keep forgetting from doing harm, each found by trying
// without it:
//
//   - A node is never forgotten while it has a connection.
//     DisconnectClient does not reset connections: they stall until they
//     time out. So connections are counted per node, and a node with two,
//     one of which ended, is kept for the other's sake.
//   - A node is not forgotten the moment its last connection ended: what
//     is left of the close needs the peer for a few seconds yet.
type peers struct {
	srv           *tailcat.Server
	name          string // the server, for the log
	logf          logger.Logf
	afterConnect  time.Duration
	afterAnnounce time.Duration

	mu   sync.Mutex
	uses map[key.NodePublic]*peerUse
}

// peerUse is what one client node has going through the server.
type peerUse struct {
	live  int         // connections open, accepted through the listener
	gen   uint64      // the timers armed so far, so that a stale one does nothing
	timer *time.Timer // armed while live is zero: when it fires, the node is forgotten
}

func newPeers(srv *tailcat.Server, name string, logf logger.Logf, afterConnect, afterAnnounce time.Duration) *peers {
	if logf == nil {
		logf = logger.Discard
	}
	return &peers{
		srv: srv, name: name, logf: logf,
		afterConnect: afterConnect, afterAnnounce: afterAnnounce,
		uses: map[key.NodePublic]*peerUse{},
	}
}

// admit is the server's AllowClient. Every client is admitted, as it was
// without this: the pre-shared key inside the tunnel is what admits them.
// The node is noted here, at its first meow, since that is the moment
// tailcat keeps it from, and a client may meow and never open a connection:
// a route that lost a race to another does.
func (p *peers) admit(k key.NodePublic) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.uses[k]
	if u == nil {
		u = &peerUse{}
		p.uses[k] = u
	}
	p.armLocked(k, u, p.afterAnnounce)
	return true
}

// listener is ln with every connection it accepts counted for the client
// node it came from.
func (p *peers) listener(ln net.Listener) net.Listener {
	return &peerListener{Listener: ln, p: p}
}

type peerListener struct {
	net.Listener
	p *peers
}

func (l *peerListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.p.wrap(c), nil
}

// wrap counts c for the client node it came from. A connection from a node
// that is not known, which no in-time client's is, goes on uncounted.
func (p *peers) wrap(c net.Conn) net.Conn {
	node, ok := p.srv.PeerKey(c.RemoteAddr())
	if !ok {
		return c
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.uses[node]
	if u == nil {
		u = &peerUse{}
		p.uses[node] = u
	}
	u.live++
	u.disarmLocked()
	return &peerConn{Conn: c, p: p, node: node}
}

// peerConn is one connection of one client node, counted until it closes.
type peerConn struct {
	net.Conn
	p    *peers
	node key.NodePublic
	once sync.Once
}

// Close ends the connection and counts it ended, however often it is
// called: a connection closed twice ended once.
func (c *peerConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.p.release(c.node) })
	return err
}

// release notes that one of node's connections ended, and starts the wait
// after which node is forgotten when none is left.
func (p *peers) release(node key.NodePublic) {
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.uses[node]
	if u == nil || u.live == 0 {
		return
	}
	u.live--
	if u.live == 0 {
		p.armLocked(node, u, p.afterConnect)
	}
}

// armLocked starts the wait at the end of which node is forgotten if
// nothing of it changed meanwhile. gen is what tells that it did.
func (p *peers) armLocked(node key.NodePublic, u *peerUse, wait time.Duration) {
	u.disarmLocked()
	u.gen++
	gen := u.gen
	u.timer = time.AfterFunc(wait, func() { p.forget(node, gen) })
}

func (u *peerUse) disarmLocked() {
	if u.timer != nil {
		u.timer.Stop()
		u.timer = nil
	}
}

// forget is called when the wait started by armLocked ran out: the node has
// had no connection for all of it, or never opened one. It is dropped from
// the server, which could not be done earlier: it would have left a
// connection that was still open stalled.
//
// The server is asked with the lock let go, and that is not a detail. It
// takes locks of its own inside, among them those of the network stack
// that a connection of this node closing holds; and that close waits for
// this lock to count itself ended. Asked under the lock, the two wait for
// each other for good.
func (p *peers) forget(node key.NodePublic, gen uint64) {
	p.mu.Lock()
	u := p.uses[node]
	if u == nil || u.live > 0 || u.gen != gen {
		// Connected again since, or stopped, or a timer that was
		// replaced: this wait is not the one that counts.
		p.mu.Unlock()
		return
	}
	u.disarmLocked()
	delete(p.uses, node)
	p.mu.Unlock()
	p.srv.DisconnectClient(node)
	p.logf("tunnel: %s forgot client %s", p.name, node.ShortString())
}

// stop disarms every wait: the server is closing, and takes its nodes
// with it.
func (p *peers) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, u := range p.uses {
		u.disarmLocked()
	}
	p.uses = map[key.NodePublic]*peerUse{}
}
