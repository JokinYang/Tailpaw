package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// echoPort is the tunnel port the echo servers in these tests listen on. It
// is the port the real agent serves SSH on.
const echoPort = 22

var loopback = netip.MustParseAddr("127.0.0.1")

// testLogf returns a logger that buffers output and dumps it when the test
// fails. With TAILPAW_TEST_LOGS=1 it also writes through immediately, which
// is the only way to see anything when a test dies from its own timeout.
func testLogf(t *testing.T, prefix string) logger.Logf {
	var mu sync.Mutex
	var buf bytes.Buffer
	always := os.Getenv("TAILPAW_TEST_LOGS") != ""
	t.Cleanup(func() {
		if !t.Failed() && !always {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		out := buf.String()
		if len(out) > 24000 {
			out = out[len(out)-24000:]
		}
		t.Logf("--- %s logs ---\n%s", prefix, out)
	})
	return logger.WithPrefix(func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		if always {
			fmt.Fprintf(os.Stderr, format+"\n", args...)
		} else {
			fmt.Fprintf(&buf, format+"\n", args...)
		}
	}, prefix+": ")
}

// startDERP starts an embedded relay on loopback with ephemeral ports, so
// nothing here ever listens on a real interface.
func startDERP(t *testing.T) *EmbeddedDERP {
	t.Helper()
	d, err := StartEmbeddedDERP(context.Background(), DERPConfig{
		DERPAddr: "127.0.0.1:0",
		STUNAddr: "127.0.0.1:0",
		Logf:     testLogf(t, "derp"),
	})
	if err != nil {
		t.Fatalf("StartEmbeddedDERP: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// echoServer is a tailcat server that answers each line with "<name> <line>".
type echoServer struct {
	name    string
	srv     *tailcat.Server
	priv    *tailcat.PrivateKey
	ln      net.Listener
	peers   sync.Map // short node key -> *atomic.Int32
	noPeer  atomic.Int32
	accepts atomic.Int32
}

func startEcho(t *testing.T, name string, priv *tailcat.PrivateKey, region *tailcfg.DERPRegion) *echoServer {
	t.Helper()
	es := &echoServer{name: name, priv: priv}
	es.srv = &tailcat.Server{
		Key:          priv.Private,
		PresharedKey: priv.Public.PresharedKey,
		Region:       region,
		Logf:         testLogf(t, "server-"+name),
	}
	if err := es.srv.Start(); err != nil {
		t.Fatalf("server %s: Start: %v", name, err)
	}
	ln, err := es.srv.Listen(context.Background(), "tcp", fmt.Sprintf(":%d", echoPort))
	if err != nil {
		es.srv.Close()
		t.Fatalf("server %s: Listen: %v", name, err)
	}
	es.ln = ln
	go es.serve()
	t.Cleanup(func() {
		ln.Close()
		es.srv.Close()
	})
	return es
}

func (es *echoServer) serve() {
	for {
		c, err := es.ln.Accept()
		if err != nil {
			return
		}
		go es.handle(c)
	}
}

func (es *echoServer) handle(c net.Conn) {
	defer c.Close()
	es.accepts.Add(1)
	// PeerKey only resolves for peers the WireGuard tunnel authenticated.
	if k, ok := es.srv.PeerKey(c.RemoteAddr()); ok {
		v, _ := es.peers.LoadOrStore(k.ShortString(), new(atomic.Int32))
		v.(*atomic.Int32).Add(1)
	} else {
		es.noPeer.Add(1)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return
	}
	fmt.Fprintf(c, "%s %s", es.name, line)
}

// closeClient releases a client, draining first: the TCP stack lives in this
// process, so exiting right after Close can lose the final ACK.
func closeClient(c *tailcat.Client) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	c.DrainTCP(ctx)
	cancel()
	c.Close()
}

// dialEcho opens one connection through c and exchanges a line.
func dialEcho(ctx context.Context, c *tailcat.Client) (string, time.Duration, error) {
	t0 := time.Now()
	conn, err := c.DialTCPPort(ctx, echoPort)
	if err != nil {
		return "", 0, fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(30 * time.Second)
	}
	conn.SetDeadline(deadline)
	if _, err := fmt.Fprintln(conn, "hello"); err != nil {
		return "", 0, fmt.Errorf("write: %w", err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return "", 0, fmt.Errorf("read: %w", err)
	}
	return strings.TrimSpace(line), time.Since(t0), nil
}

// echo dials with a fresh client keyed by ckey: the one-shot CLI pattern,
// which pays for a new relay connection and WireGuard handshake every time.
func echo(ctx context.Context, logf logger.Logf, addr tailcat.Addr, ckey key.NodePrivate) (string, time.Duration, error) {
	c := &tailcat.Client{Server: addr, Key: ckey, Logf: logf}
	defer closeClient(c)
	return dialEcho(ctx, c)
}

func summarize(ds []time.Duration) string {
	if len(ds) == 0 {
		return "n=0"
	}
	s := append([]time.Duration(nil), ds...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	at := func(p float64) time.Duration { return s[int(p*float64(len(s)-1))] }
	var sum time.Duration
	for _, d := range s {
		sum += d
	}
	return fmt.Sprintf("n=%d min=%v p50=%v p95=%v max=%v mean=%v", len(s), s[0], at(0.5), at(0.95), s[len(s)-1], sum/time.Duration(len(s)))
}

// TestLoopbackTunnel is the hermetic baseline: embedded relay with a pinned
// self-signed certificate, one server, clients through the tunnel, and
// PeerKey resolving the authenticated client.
func TestLoopbackTunnel(t *testing.T) {
	derp := startDERP(t)
	region := derp.Region(loopback)
	priv := tailcat.NewPrivateKey()
	es := startEcho(t, "loopback", priv, region)
	addr := es.srv.TailcatAddr()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	t0 := time.Now()
	if err := derp.WaitConnected(ctx, priv.Private.Public()); err != nil {
		t.Fatalf("server never registered with the embedded relay: %v", err)
	}
	t.Logf("server registered with the embedded relay %v after Start", time.Since(t0))
	st := es.srv.Status()
	t.Logf("Status().Self.Relay=%q right after the relay connection was up", st.Self.Relay)

	// The address the agent prints must equal the one synthesized from the
	// identity file, or pairing strings could not be rebuilt after a restart.
	if got, want := string(addr), string(SynthesizeAddr(priv.Public, region)); got != want {
		t.Fatalf("TailcatAddr != SynthesizeAddr:\n got  %s\n want %s", got, want)
	}

	var lat []time.Duration
	for i := range 5 {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		reply, d, err := echo(ctx, testLogf(t, fmt.Sprintf("fresh-%d", i)), addr, key.NewNode())
		cancel()
		if err != nil {
			t.Fatalf("fresh client %d: %v", i, err)
		}
		if reply != "loopback hello" {
			t.Fatalf("fresh client %d: reply %q", i, reply)
		}
		lat = append(lat, d)
	}
	t.Logf("fresh-client dials (one-shot CLI pattern): %s", summarize(lat))

	ckey := key.NewNode()
	c := &tailcat.Client{Server: addr, Key: ckey, Logf: testLogf(t, "longlived")}
	defer closeClient(c)
	lat = nil
	for i := range 10 {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		reply, d, err := dialEcho(ctx, c)
		cancel()
		if err != nil {
			t.Fatalf("long-lived client %d: %v", i, err)
		}
		if reply != "loopback hello" {
			t.Fatalf("long-lived client %d: reply %q", i, reply)
		}
		lat = append(lat, d)
	}
	t.Logf("long-lived client dials (MCP pattern): %s", summarize(lat))

	v, ok := es.peers.Load(ckey.Public().ShortString())
	if !ok {
		t.Fatalf("server never saw the long-lived client's node key")
	}
	if n := v.(*atomic.Int32).Load(); n != 10 {
		t.Fatalf("server saw %d connections from the long-lived client, want 10", n)
	}
	if es.noPeer.Load() != 0 {
		t.Fatalf("%d accepted connections had no peer key", es.noPeer.Load())
	}
}

func TestAddrSynth(t *testing.T) {
	priv := tailcat.NewPrivateKey()
	region := func(ip string) *tailcfg.DERPRegion {
		return &tailcfg.DERPRegion{
			RegionID:   DefaultLANRegionID,
			RegionCode: DefaultLANRegionCode,
			Nodes: []*tailcfg.DERPNode{{
				Name:     DefaultDERPHostName,
				RegionID: DefaultLANRegionID,
				HostName: DefaultDERPHostName,
				IPv4:     ip,
				IPv6:     "none",
				STUNPort: 47475,
				DERPPort: 47475,
				CertName: "sha256-raw:" + strings.Repeat("ab", 32),
			}},
		}
	}
	addr := SynthesizeAddr(priv.Public, region("192.168.1.20"))
	ci, err := ParseAddr(addr)
	if err != nil {
		t.Fatalf("ParseAddr: %v", err)
	}
	if !ci.ServerPublic.Equal(priv.Public.ServerPublic) || !ci.ServerDiscoPublic.Equal(priv.Public.ServerDiscoPublic) || !ci.PresharedKey.Equal(priv.Public.PresharedKey) {
		t.Fatalf("identity did not survive the round trip")
	}
	if len(ci.Region) != 1 || len(ci.Region[0].Nodes) != 1 {
		t.Fatalf("want one embedded region with one node, got %+v", ci.Region)
	}
	n := ci.Region[0].Nodes[0]
	for field, pair := range map[string][2]string{
		"IPv4":     {n.IPv4, "192.168.1.20"},
		"HostName": {n.HostName, DefaultDERPHostName},
		"Name":     {n.Name, DefaultDERPHostName},
		"CertName": {n.CertName, "sha256-raw:" + strings.Repeat("ab", 32)},
	} {
		if pair[0] != pair[1] {
			t.Errorf("node %s = %q, want %q", field, pair[0], pair[1])
		}
	}
	if n.STUNPort != 47475 || n.DERPPort != 47475 {
		t.Errorf("ports = %d/%d, want 47475/47475", n.STUNPort, n.DERPPort)
	}
	// Addr zeroes the region's ID and ParseAddr restores a positional one;
	// the value is not meaningful and nothing may depend on it.
	t.Logf("region id after round trip: %d (synthesized with %d); address is %d bytes", ci.Region[0].RegionID, DefaultLANRegionID, len(addr))

	// Re-pointing the same identity at another relay only changes the region.
	ci2, err := ParseAddr(SynthesizeAddr(ci, region("10.1.2.3")))
	if err != nil {
		t.Fatalf("ParseAddr: %v", err)
	}
	if got := ci2.Region[0].Nodes[0].IPv4; got != "10.1.2.3" {
		t.Errorf("re-pointed IPv4 = %q, want 10.1.2.3", got)
	}
	if !ci2.PresharedKey.Equal(priv.Public.PresharedKey) {
		t.Errorf("pre-shared key changed when re-pointing")
	}
}

// TestCertPinning checks how the DERP client treats the relay's certificate:
// the pin must be required, and InsecureForTests is only a control.
func TestCertPinning(t *testing.T) {
	derp := startDERP(t)
	priv := tailcat.NewPrivateKey()
	startEcho(t, "pin", priv, derp.Region(loopback))

	cases := []struct {
		name   string
		mutate func(n *tailcfg.DERPNode)
		wantOK bool
	}{
		{name: "pinned", wantOK: true},
		{name: "wrong-pin", mutate: func(n *tailcfg.DERPNode) { n.CertName = "sha256-raw:" + strings.Repeat("ab", 32) }},
		{name: "unpinned-unknown-CA", mutate: func(n *tailcfg.DERPNode) { n.CertName = "" }},
		{name: "insecure-control", mutate: func(n *tailcfg.DERPNode) { n.CertName = ""; n.InsecureForTests = true }, wantOK: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			region := derp.Region(loopback)
			node := &tailcfg.DERPNode{}
			*node = *region.Nodes[0]
			region.Nodes = []*tailcfg.DERPNode{node}
			if tc.mutate != nil {
				tc.mutate(node)
			}
			c := &tailcat.Client{Server: SynthesizeAddr(priv.Public, region), Key: key.NewNode(), Logf: testLogf(t, "client")}
			defer closeClient(c)
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			t0 := time.Now()
			_, err := c.Ping(ctx)
			if (err == nil) != tc.wantOK {
				t.Fatalf("Ping error = %v after %v, wantOK = %v", err, time.Since(t0), tc.wantOK)
			}
			t.Logf("Ping error = %v after %v", err, time.Since(t0))
		})
	}
}

// TestOfflineStart covers the agent's public-relay instance when no relay is
// reachable: starting must fail fast rather than hang, and a cached DERP map
// must be enough to start and serve.
func TestOfflineStart(t *testing.T) {
	derp := startDERP(t)
	region := derp.Region(loopback)
	priv := tailcat.NewPrivateKey()
	dm := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{region.RegionID: region}}
	dmJSON, err := json.Marshal(dm)
	if err != nil {
		t.Fatalf("marshaling DERP map: %v", err)
	}
	const refusedURL = "http://127.0.0.1:1/derpmap.json"
	const blackholedURL = "http://192.0.2.1:9/derpmap.json"

	type step struct {
		name     string
		url      string
		cache    *memCache
		regionID tailcfg.DERPRegionID
		wantErr  bool
	}
	cached := func(url string, age time.Duration) *memCache {
		c := newMemCache()
		c.put(url, dmJSON, time.Now().Add(-age))
		return c
	}
	steps := []step{
		// Nothing cached and nothing reachable: must fail, and must fail fast.
		{name: "no-cache", url: refusedURL, cache: newMemCache(), wantErr: true},
		// A stale cache is revalidated first, then used when that fails.
		{name: "stale-cache", url: refusedURL, cache: cached(refusedURL, 2*time.Hour), regionID: region.RegionID},
		// Same, but with the region chosen by netcheck instead of pinned.
		{name: "stale-cache-auto-region", url: refusedURL, cache: cached(refusedURL, 2*time.Hour)},
		// A fresh cache is used without touching the network at all.
		{name: "fresh-cache", url: blackholedURL, cache: cached(blackholedURL, 0), regionID: region.RegionID},
	}
	if !testing.Short() {
		// A stale cache behind a blackholed map server costs the fetch timeout.
		steps = append(steps, step{name: "stale-cache-blackholed-url", url: blackholedURL, cache: cached(blackholedURL, 2*time.Hour), regionID: region.RegionID})
	}

	for _, s := range steps {
		t.Run(s.name, func(t *testing.T) {
			srv := &tailcat.Server{
				Key:          priv.Private,
				PresharedKey: priv.Public.PresharedKey,
				RegionID:     s.regionID,
				DERPMapURL:   s.url,
				DERPMapCache: s.cache,
				Logf:         testLogf(t, "server"),
			}
			t0 := time.Now()
			err := srv.Start()
			took := time.Since(t0)
			if s.wantErr {
				if err == nil {
					srv.Close()
					t.Fatalf("Start succeeded without a cache or network")
				}
				t.Logf("Start failed after %v: %v", took, err)
				return
			}
			if err != nil {
				t.Fatalf("Start after %v: %v", took, err)
			}
			t.Cleanup(func() { srv.Close() })
			t.Logf("Start succeeded after %v", took)

			// Serve echo on it, as the agent would serve SSH.
			es := &echoServer{name: "offline", srv: srv, priv: priv}
			ln, err := srv.Listen(context.Background(), "tcp", fmt.Sprintf(":%d", echoPort))
			if err != nil {
				t.Fatalf("Listen: %v", err)
			}
			es.ln = ln
			go es.serve()
			t.Cleanup(func() { ln.Close() })

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			reply, d, err := echo(ctx, testLogf(t, "client"), srv.TailcatAddr(), key.NewNode())
			if err != nil {
				t.Fatalf("echo through cached relay: %v", err)
			}
			t.Logf("echo through the cached relay: %q in %v", reply, d)
		})
	}
}

// TestDualServerSameKey runs two servers with the same identity on two
// relays, as the agent does (public relay and embedded LAN relay), with
// clients in this process, as the local tool does.
//
// Both servers derive the same disco key, so endpoint discovery could cross
// wires between the instances. Misrouted packets would only be dropped (each
// WireGuard session has its own keys), which shows up as stalls, so this
// measures latency as well as correctness.
//
// One rule is load-bearing: a server keeps a single path per client node
// key, so concurrent clients that share a key clobber each other's paths and
// never complete a handshake. Reusing the key of a closed client can also
// stall for about five seconds while the server's stale path is still
// trusted (reproduced on Windows, not on Linux). Tailpaw therefore never
// sets tailcat.Client.Key: every client it builds is a new node. The
// variants below are the shapes Tailpaw actually uses, plus the rejected
// one, kept as a measurement.
func TestDualServerSameKey(t *testing.T) {
	type variant struct {
		name      string
		workers   int
		dials     int    // per worker
		keyMode   string // "ephemeral": new key per dial; otherwise keys is set up as named
		sharedKey bool   // both targets use the same key
		longLived bool
	}
	variants := []variant{
		// Parallel one-shot commands, e.g. an agent running two at once.
		{name: "concurrent-ephemeral-keys", workers: 8, dials: 12, keyMode: "ephemeral"},
		// One-shot commands run one after another.
		{name: "sequential-ephemeral-keys", workers: 1, dials: 12, keyMode: "ephemeral"},
		// A long-lived process racing both tunnel paths: one client per server.
		{name: "two-longlived-clients-shared-key", workers: 2, dials: 20, sharedKey: true, longLived: true},
	}
	if !testing.Short() {
		// Rejected: every dial after the first stalls ~5 s. Kept to measure it.
		variants = append(variants, variant{name: "sequential-reused-key", workers: 1, dials: 6, sharedKey: true})
	}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			derpA, derpB := startDERP(t), startDERP(t)
			priv := tailcat.NewPrivateKey()
			regionA, regionB := derpA.Region(loopback), derpB.Region(loopback)
			servers := []*echoServer{
				startEcho(t, "A", priv, regionA),
				startEcho(t, "B", priv, regionB),
			}
			addrs := []tailcat.Addr{SynthesizeAddr(priv.Public, regionA), SynthesizeAddr(priv.Public, regionB)}
			keys := []key.NodePrivate{key.NewNode(), key.NewNode()}
			if v.sharedKey {
				keys[1] = keys[0]
			}
			clientKey := func(target int) key.NodePrivate {
				if v.keyMode == "ephemeral" {
					return key.NewNode()
				}
				return keys[target]
			}
			// Long-lived workers each own one server; fresh ones alternate.
			targetOf := func(w, i int) int {
				if v.longLived {
					return w % 2
				}
				return (w + i) % 2
			}

			type result struct {
				target int
				reply  string
				took   time.Duration
				err    error
			}
			results := make(chan result, v.workers*v.dials)
			var wg sync.WaitGroup
			for w := range v.workers {
				wg.Add(1)
				go func(w int) {
					defer wg.Done()
					logf := testLogf(t, fmt.Sprintf("worker-%d", w))
					var held *tailcat.Client
					if v.longLived {
						target := targetOf(w, 0)
						held = &tailcat.Client{Server: addrs[target], Key: keys[target], Logf: logf}
						defer closeClient(held)
					}
					for i := range v.dials {
						target := targetOf(w, i)
						ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
						var reply string
						var took time.Duration
						var err error
						if held != nil {
							reply, took, err = dialEcho(ctx, held)
						} else {
							reply, took, err = echo(ctx, logf, addrs[target], clientKey(target))
						}
						cancel()
						results <- result{target, reply, took, err}
					}
				}(w)
			}
			wg.Wait()
			close(results)

			var lat [2][]time.Duration
			var failed, wrong int
			for r := range results {
				if r.err != nil {
					failed++
					t.Errorf("dial to server %c: %v", 'A'+r.target, r.err)
					continue
				}
				if want := string(rune('A' + r.target)); !strings.HasPrefix(r.reply, want+" ") {
					wrong++
					t.Errorf("dialed server %s, answered by %q", want, r.reply)
				}
				lat[r.target] = append(lat[r.target], r.took)
			}
			var stalls int
			for _, ds := range lat {
				for _, d := range ds {
					if d > 3*time.Second {
						stalls++
					}
				}
			}
			for i, s := range servers {
				if got, want := s.accepts.Load(), int32(v.workers*v.dials/2); got != want {
					t.Errorf("server %c accepted %d connections, want %d", 'A'+i, got, want)
				}
				if s.noPeer.Load() != 0 {
					t.Errorf("server %c: %d connections without a peer key", 'A'+i, s.noPeer.Load())
				}
			}
			// Stalls are reported, not asserted: under concurrency the
			// direct-path discovery can lose a handshake packet, and
			// WireGuard retries after 5s (seen once in 96 dials on Linux).
			// Dial budgets must therefore allow at least 6s.
			t.Logf("%d of %d dials slower than 3s", stalls, v.workers*v.dials)
			t.Logf("server A: %s", summarize(lat[0]))
			t.Logf("server B: %s", summarize(lat[1]))
			t.Logf("failed: %d; answered by the wrong server: %d", failed, wrong)
		})
	}
}

// TestFootprint records what two relays, two servers and two clients cost in
// one process, for the agent (two instances) and the local tool (racing both
// tunnel paths).
func TestFootprint(t *testing.T) {
	baseRSS, baseGoroutines := rssBytes(), runtime.NumGoroutine()
	derpA, derpB := startDERP(t), startDERP(t)
	priv := tailcat.NewPrivateKey()
	regionA, regionB := derpA.Region(loopback), derpB.Region(loopback)
	startEcho(t, "A", priv, regionA)
	startEcho(t, "B", priv, regionB)
	addrs := []tailcat.Addr{SynthesizeAddr(priv.Public, regionA), SynthesizeAddr(priv.Public, regionB)}
	clients := []*tailcat.Client{
		{Server: addrs[0], Key: key.NewNode(), Logf: testLogf(t, "client-A")},
		{Server: addrs[1], Key: key.NewNode(), Logf: testLogf(t, "client-B")},
	}
	defer closeClient(clients[0])
	defer closeClient(clients[1])
	for i, c := range clients {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		reply, _, err := dialEcho(ctx, c)
		cancel()
		if err != nil {
			t.Fatalf("client %c: %v", 'A'+i, err)
		}
		if !strings.HasPrefix(reply, string(rune('A'+i))+" ") {
			t.Fatalf("client %c answered by %q", 'A'+i, reply)
		}
	}
	rss, goroutines := rssBytes(), runtime.NumGoroutine()
	t.Logf("2 relays + 2 servers + 2 clients: RSS %.1f -> %.1f MiB (+%.1f), goroutines %d -> %d",
		float64(baseRSS)/(1<<20), float64(rss)/(1<<20), float64(rss-baseRSS)/(1<<20), baseGoroutines, goroutines)
}

// TestPublicDERP exercises Tailscale's public relays: how long Start takes
// with a real DERP map, when Relay is reported as selected, and when a client
// can actually get through. It is opt-in because it leaves the loopback.
func TestPublicDERP(t *testing.T) {
	if os.Getenv("TAILPAW_TEST_PUBLIC_DERP") == "" {
		t.Skip("set TAILPAW_TEST_PUBLIC_DERP=1 to use Tailscale's public relays")
	}
	priv := tailcat.NewPrivateKey()
	cache := newMemCache()
	es := &echoServer{name: "public", priv: priv}
	es.srv = &tailcat.Server{
		Key:          priv.Private,
		PresharedKey: priv.Public.PresharedKey,
		RegionID:     -1, // pick the nearest region, as a fresh agent does
		DERPMapCache: cache,
		Logf:         testLogf(t, "server"),
	}
	t0 := time.Now()
	if err := es.srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	started := time.Since(t0)
	t.Cleanup(func() { es.srv.Close() })

	deadline := time.Now().Add(30 * time.Second)
	var relay string
	var relayAfter time.Duration
	for time.Now().Before(deadline) {
		if st := es.srv.Status(); st.Self != nil && st.Self.Relay != "" {
			relay, relayAfter = st.Self.Relay, time.Since(t0)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("Start took %v (map fetch + netcheck); Status().Self.Relay=%q selected %v after Start", started, relay, relayAfter-started)

	// Serve echo on it, as the agent would serve SSH.
	ln, err := es.srv.Listen(context.Background(), "tcp", fmt.Sprintf(":%d", echoPort))
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	es.ln = ln
	go es.serve()
	t.Cleanup(func() { ln.Close() })

	c := &tailcat.Client{Server: es.srv.TailcatAddr(), Key: key.NewNode(), Logf: testLogf(t, "client")}
	defer closeClient(c)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	t1 := time.Now()
	res, err := c.Ping(ctx)
	if err != nil {
		t.Fatalf("Ping through the public relay after %v: %v", time.Since(t1), err)
	}
	t.Logf("client Ping took %v (meow round trip %v), finishing %v after Start", time.Since(t1), res.Latency, time.Since(t0))
	reply, d, err := dialEcho(ctx, c)
	if err != nil {
		t.Fatalf("echo: %v", err)
	}
	t.Logf("echo through the public relay: %q in %v", reply, d)
	if res, err := c.DiscoPing(ctx); err != nil {
		t.Logf("DiscoPing: %v", err)
	} else {
		t.Logf("DiscoPing result (Endpoint set means a direct path): %+v", res)
	}
}

// memCache is an in-memory tailcat.DERPMapCache with controllable ages.
type memCache struct {
	mu sync.Mutex
	m  map[string]memCacheEntry
}

type memCacheEntry struct {
	data []byte
	etag string
	at   time.Time
}

func newMemCache() *memCache { return &memCache{m: map[string]memCacheEntry{}} }

func (c *memCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

func (c *memCache) put(url string, data []byte, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[url] = memCacheEntry{data: data, at: at}
}

func (c *memCache) Get(url string) ([]byte, string, time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[url]
	return e.data, e.etag, e.at, ok
}

func (c *memCache) Put(url string, data []byte, etag string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[url] = memCacheEntry{data: data, etag: etag, at: time.Now()}
	return nil
}
