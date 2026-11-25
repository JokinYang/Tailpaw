package tunnel

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
)

// The tests of what a device keeps of its clients. Each has a device whose
// servers let go of client nodes after waits short enough to watch, with
// both relay instances up as on a device with internet access.

const (
	// peerWait is how long such a device lets a client node go after its
	// last connection ended.
	peerWait = 1500 * time.Millisecond
	// peerAnnounce is how long it keeps one that announced itself and
	// opened nothing.
	peerAnnounce = 8 * peerWait
)

// startPeerDevice starts such a device, serving lines on both of its
// tunnels, and returns it with the addresses to reach it by and the two
// serving listeners.
func startPeerDevice(t *testing.T) (*Node, string, string, *held, *held) {
	t.Helper()
	id, err := LoadOrCreateIdentity(filepath.Join(t.TempDir(), IdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	startWANRelay(t, id)
	n, err := Start(context.Background(), NodeOptions{
		Identity: id, DataDir: t.TempDir(),
		RelayAddr: "127.0.0.1:0", STUNAddr: "127.0.0.1:0",
		WAN:          true,
		RetryEvery:   50 * time.Millisecond, // a failure would show fast
		StartBudget:  5 * time.Second,
		ForgetAfter:  peerWait,
		AnnounceWait: peerAnnounce,
		Logf:         testLogf(t, "node"),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { n.Close() }) //nolint:errcheck
	ctx, _ := timeoutCtx(t, 20*time.Second)
	wanLn, err := n.ListenWAN(ctx)
	if err != nil {
		t.Fatalf("the public relay instance never listened: %v (last error: %v)", err, n.WANError())
	}
	derpPort, stunPort := n.RelayPorts()
	wanAddr, err := id.WANAddr()
	if err != nil {
		t.Fatal(err)
	}
	lanAddr, err := RelayAddr(wanAddr, netip.MustParseAddr("127.0.0.1"), derpPort, stunPort, id.DERPCertHash())
	if err != nil {
		t.Fatalf("RelayAddr: %v", err)
	}
	return n, lanAddr, wanAddr, serveLines(n.LANListener(), "lan"), serveLines(wanLn, "wan")
}

// tracked is how many client nodes a server is counting.
func tracked(p *peers) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.uses)
}

// kept reports whether the server still has the client node a connection
// came from. from is the address the connection came from, as it was while
// it was open: a closed connection no longer says.
func kept(srv *tailcat.Server, from net.Addr) bool {
	_, ok := srv.PeerKey(from)
	return ok
}

// keptWithin waits for the server to have, or not to have, the client node
// a connection came from, and reports whether it did within.
func keptWithin(srv *tailcat.Server, from net.Addr, want bool, within time.Duration) bool {
	deadline := time.Now().Add(within)
	for {
		if kept(srv, from) == want {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestClientsAreLetGoAfterTheirConnections is a device serving one client
// after another, on both of its tunnels. tailcat keeps a client from its
// first meow until DisconnectClient, and nothing else ever removes it;
// every Tailpaw client is a new node. Left alone, the device kept one
// peer for every connection it ever served.
//
// A node is let go some time after its last connection ended, and not at
// once: what is left of the close needs it.
func TestClientsAreLetGoAfterTheirConnections(t *testing.T) {
	n, lanAddr, wanAddr, lanHeld, wanHeld := startPeerDevice(t)
	for _, path := range []struct {
		name string
		addr string
		srv  *tailcat.Server
		held *held
	}{{"lan", lanAddr, n.lan, lanHeld}, {"wan", wanAddr, n.wan, wanHeld}} {
		var from []net.Addr
		for i := range 4 {
			ctx, cancel := timeoutCtx(t, 30*time.Second)
			reply, err := dialEchoLine(ctx, path.addr, testLogf(t, fmt.Sprintf("%s-%d", path.name, i)))
			cancel()
			if err != nil || reply != path.name+" hello" {
				t.Fatalf("%s client %d: %q, %v", path.name, i, reply, err)
			}
			from = append(from, path.held.nth(i+1, 5*time.Second))
			// The client is closed, and its node is not let go on
			// the spot.
			if !kept(path.srv, from[i]) {
				t.Fatalf("%s: client %d was let go as its connection ended", path.name, i)
			}
		}
		// Some time after the last of them ended, every node is gone:
		// nothing is left of any client the server served.
		for i, addr := range from {
			if !keptWithin(path.srv, addr, false, 4*peerWait) {
				t.Errorf("%s: the server still has client %d more than %v after its connection ended", path.name, i, 4*peerWait)
			}
		}
		if got := tracked(n.lanPeers) + tracked(n.wanPeers); got != 0 {
			t.Errorf("%s: %d client node(s) are still counted after they were let go", path.name, got)
		}
	}

	// And the device serves as before: a client is admitted, answered,
	// and let go again.
	ctx, cancel := timeoutCtx(t, 30*time.Second)
	defer cancel()
	if reply, err := dialEchoLine(ctx, lanAddr, testLogf(t, "after")); err != nil || reply != "lan hello" {
		t.Fatalf("a client after all the others were let go: %q, %v", reply, err)
	}
}

// TestClientIsKeptWhileItHasAConnection is one client node with two
// connections, and one of them ends. DisconnectClient does not reset
// connections, it leaves them to stall: so a node is let go only once none
// is left. Let go when the first ended, the other stalled for good.
func TestClientIsKeptWhileItHasAConnection(t *testing.T) {
	n, lanAddr, _, lanHeld, _ := startPeerDevice(t)
	c, err := NewClient(lanAddr, ClientOptions{Logf: testLogf(t, "client")})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := timeoutCtx(t, 30*time.Second)
	defer cancel()
	dial := func() (net.Conn, *bufio.Reader) {
		conn, err := c.Dial(ctx, SSHPort)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		return conn, bufio.NewReader(conn)
	}
	a, ra := dial()
	b, rb := dial()
	if got, err := lineOn(ctx, ra, a, "one"); err != nil || got != "lan one" {
		t.Fatalf("the first connection: %q, %v", got, err)
	}
	if got, err := lineOn(ctx, rb, b, "two"); err != nil || got != "lan two" {
		t.Fatalf("the second connection: %q, %v", got, err)
	}
	fromA, fromB := lanHeld.nth(1, 0), lanHeld.nth(2, 0)
	ka, _ := n.lan.PeerKey(fromA)
	kb, _ := n.lan.PeerKey(fromB)
	if ka.IsZero() || ka != kb {
		t.Fatalf("the two connections did not come from one client node: %s and %s", ka, kb)
	}

	// One ends. Well past the wait the node is still there, for the
	// other's sake, and the other still carries a line.
	a.Close()
	if !lanHeld.openWithin(1, 10*time.Second) {
		t.Fatal("the server's end of the first connection did not close")
	}
	time.Sleep(3 * peerWait)
	if !kept(n.lan, fromB) {
		t.Fatal("the client node was let go while it had a connection open")
	}
	if got, err := lineOn(ctx, rb, b, "still here"); err != nil || got != "lan still here" {
		t.Fatalf("after the other connection ended, this one: %q, %v", got, err)
	}

	// The last one ends, and after the usual wait the node is gone.
	b.Close()
	if !keptWithin(n.lan, fromB, false, 4*peerWait) {
		t.Fatalf("the client node was kept more than %v after its last connection ended", 4*peerWait)
	}
}

// TestAnnouncedClientIsGivenTimeToConnect is a client that announced
// itself and has opened no connection. That is a route still on its way,
// which may take as long as a route has; and a route that lost a race to
// another, which never opens one at all. The first must find its node
// there when it connects, and the second must be let go in the end: left
// alone, a server kept every one of them.
func TestAnnouncedClientIsGivenTimeToConnect(t *testing.T) {
	n, lanAddr, wanAddr, lanHeld, _ := startPeerDevice(t)
	ctx, cancel := timeoutCtx(t, 30*time.Second)
	defer cancel()

	// Still on its way: past the wait for a connection that ended, well
	// within the one for a client that announced itself.
	slow, err := NewClient(lanAddr, ClientOptions{Logf: testLogf(t, "slow")})
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	if _, err := slow.Ping(ctx); err != nil {
		t.Fatalf("announcing: %v", err)
	}
	time.Sleep(3 * peerWait)
	conn, err := slow.Dial(ctx, SSHPort)
	if err != nil {
		t.Fatalf("a client that announced itself %v ago could not connect: %v", 3*peerWait, err)
	}
	if reply, err := lineOn(ctx, bufio.NewReader(conn), conn, "late"); err != nil || reply != "lan late" {
		t.Fatalf("the late client: %q, %v", reply, err)
	}
	conn.Close()
	// From here it is like any other: let go a while after its
	// connection ended.
	if !keptWithin(n.lan, lanHeld.nth(1, 0), false, 4*peerWait) {
		t.Fatalf("a client that announced itself was kept more than %v after its connection ended", 4*peerWait)
	}

	// Never coming: announced, and gone without a connection.
	lost, err := NewClient(wanAddr, ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lost.Ping(ctx); err != nil {
		t.Fatalf("announcing: %v", err)
	}
	lost.Abandon()
	if tracked(n.wanPeers) != 1 || len(n.wan.Status().Peer) != 1 {
		t.Fatalf("after a client announced itself, the server keeps %d and counts %d node(s), want 1", len(n.wan.Status().Peer), tracked(n.wanPeers))
	}
	time.Sleep(peerAnnounce + 3*peerWait)
	if tracked(n.wanPeers) != 0 || len(n.wan.Status().Peer) != 0 {
		t.Fatalf("%v after a client announced itself and never connected, the server keeps %d and counts %d node(s)", peerAnnounce+3*peerWait, len(n.wan.Status().Peer), tracked(n.wanPeers))
	}
}

// held is a tunnel listener answering lines until it closes. It keeps where
// every connection it took came from, for a test to ask the server about
// the client after the connection is gone.
type held struct {
	mu   sync.Mutex
	from []net.Addr // of each connection, in the order taken
	open int        // connections still open
}

// serveLines answers each line on ln with "<name> <line>", connection
// after connection, until ln closes.
func serveLines(ln net.Listener, name string) *held {
	h := &held{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			h.mu.Lock()
			h.from = append(h.from, c.RemoteAddr())
			h.open++
			h.mu.Unlock()
			go func() {
				defer func() {
					c.Close()
					h.mu.Lock()
					h.open--
					h.mu.Unlock()
				}()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if _, err := fmt.Fprintf(c, "%s %s", name, line); err != nil {
						return
					}
				}
			}()
		}
	}()
	return h
}

// nth is where the connection taken nth came from, counting from one,
// waiting within for it to be taken. It is nil if none was in time.
func (h *held) nth(n int, within time.Duration) net.Addr {
	deadline := time.Now().Add(within)
	for {
		h.mu.Lock()
		var from net.Addr
		if len(h.from) >= n {
			from = h.from[n-1]
		}
		h.mu.Unlock()
		if from != nil || time.Now().After(deadline) {
			return from
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// openWithin waits for exactly n connections to be open and reports
// whether that came to be within.
func (h *held) openWithin(n int, within time.Duration) bool {
	deadline := time.Now().Add(within)
	for {
		h.mu.Lock()
		open := h.open
		h.mu.Unlock()
		if open == n {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// lineOn writes line on conn and reads the answer back, within ctx: a
// connection that stalled fails instead of hanging.
func lineOn(ctx context.Context, r *bufio.Reader, conn net.Conn, line string) (string, error) {
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline) //nolint:errcheck
	}
	if _, err := fmt.Fprintln(conn, line); err != nil {
		return "", err
	}
	answer, err := r.ReadString('\n')
	return strings.TrimSpace(answer), err
}
