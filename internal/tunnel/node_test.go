package tunnel

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"
)

// The tests here stand in for the public relay with another embedded one
// on loopback: nothing leaves the machine, and what is exercised is the
// whole of Tailpaw's tunnel, identity and both instances included.

// startWANRelay starts the relay that plays the public one, and fixes it
// as the identity's region, as a device's first start with internet
// access would.
func startWANRelay(t *testing.T, id *Identity) *EmbeddedDERP {
	t.Helper()
	d := startDERP(t)
	if err := id.SetWANRegion(d.Region(loopback)); err != nil {
		t.Fatalf("SetWANRegion: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// serveEcho answers each line with "<name> <line>" on ln until it closes.
func serveEcho(t *testing.T, name string, ln net.Listener) *atomic.Int32 {
	t.Helper()
	var accepts atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(30 * time.Second)) //nolint:errcheck
				line, err := bufio.NewReader(c).ReadString('\n')
				if err != nil {
					return
				}
				fmt.Fprintf(c, "%s %s", name, line)
			}(c)
		}
	}()
	return &accepts
}

// dialEcho opens one connection through a tunnel client and exchanges a
// line. The client is closed before returning, as a one-shot command does.
func dialEchoLine(ctx context.Context, addr string, logf logger.Logf) (string, error) {
	c, err := NewClient(addr, ClientOptions{Logf: logf})
	if err != nil {
		return "", err
	}
	defer c.Close()
	conn, err := c.Dial(ctx, SSHPort)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline) //nolint:errcheck
	}
	if _, err := fmt.Fprintln(conn, "hello"); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func timeoutCtx(t *testing.T, d time.Duration) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx, cancel
}

func TestIdentity(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", IdentityFile)

	id, err := LoadOrCreateIdentity(path)
	if err != nil {
		t.Fatalf("LoadOrCreateIdentity: %v", err)
	}
	if id.ID() == "" || !strings.HasPrefix(id.ID(), "nodekey:") {
		t.Fatalf("ID = %q, want nodekey:<hex>", id.ID())
	}
	if _, err := id.WANAddr(); !errors.Is(err, ErrNoWANRegion) {
		t.Fatalf("WANAddr before a region is chosen: %v, want ErrNoWANRegion", err)
	}
	if _, ok := id.DERPCert(); ok {
		t.Fatalf("a new identity already has a relay certificate")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("identity file: %v", err)
	}
	if runtimeSupportsPermissions() && info.Mode().Perm() != 0o600 {
		t.Errorf("identity file mode is %v, want -rw-------", info.Mode().Perm())
	}
	// The pre-shared key is a credential: the file must not be readable by
	// other accounts, and must hold the key in the form documented.
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"preshared_key": "psk:`) || !strings.Contains(string(data), `"node_key": "privkey:`) {
		t.Errorf("identity file does not hold the keys in their text form:\n%s", data)
	}

	// A second load is the same identity, not a new one.
	again, err := LoadOrCreateIdentity(path)
	if err != nil {
		t.Fatalf("reloading: %v", err)
	}
	if again.ID() != id.ID() {
		t.Fatalf("reloading gave another identity: %s and %s", id.ID(), again.ID())
	}
	// No relay certificate yet, so no relay and no address through one.
	if got := id.LANAddr(47475, 47475); got != "" {
		t.Fatalf("LANAddr without a relay certificate: %q", got)
	}

	// The certificate is made once and kept.
	cert, err := id.EnsureDERPCert()
	if err != nil {
		t.Fatalf("EnsureDERPCert: %v", err)
	}
	hash := id.DERPCertHash()
	if len(hash) != 64 {
		t.Fatalf("certificate hash %q is not 64 hex digits", hash)
	}
	if cert2, _ := id.EnsureDERPCert(); cert2 != cert {
		t.Fatalf("EnsureDERPCert made another certificate")
	}
	lanA := id.LANAddr(47475, 47475)
	ci, err := ParseAddr(tailcat.Addr(lanA))
	if err != nil {
		t.Fatalf("LANAddr does not parse: %v", err)
	}
	if !ci.PresharedKey.Equal(id.Key().Public.PresharedKey) {
		t.Fatalf("LANAddr carries another pre-shared key")
	}
	reloaded, err := LoadOrCreateIdentity(path)
	if err != nil {
		t.Fatalf("reloading: %v", err)
	}
	if reloaded.DERPCertHash() != hash {
		t.Fatalf("the certificate did not survive a reload")
	}
	reloadedLAN := reloaded.LANAddr(47475, 47475)
	if reloadedLAN != lanA {
		t.Fatalf("LANAddr changed with the certificate: %s and %s", lanA, reloadedLAN)
	}
	if ci, _ = ParseAddr(tailcat.Addr(reloadedLAN)); ci.Region[0].Nodes[0].CertName != "sha256-raw:"+hash {
		t.Fatalf("LANAddr does not pin the relay's certificate")
	}

	// Fixing a region changes the public address and nothing else.
	wan := startWANRelay(t, id)
	wanAddr, err := id.WANAddr()
	if err != nil {
		t.Fatalf("WANAddr: %v", err)
	}
	ciWAN, err := ParseAddr(tailcat.Addr(wanAddr))
	if err != nil {
		t.Fatalf("WANAddr does not parse: %v", err)
	}
	if !ciWAN.PresharedKey.Equal(ci.PresharedKey) || !ciWAN.ServerPublic.Equal(ci.ServerPublic) {
		t.Fatalf("WANAddr and LANAddr are not the same identity")
	}
	if got := string(SynthesizeAddr(ciWAN, wan.Region(loopback))); got != wanAddr {
		t.Fatalf("WANAddr is not the identity through the fixed region:\n got %s\nwant %s", got, wanAddr)
	}
	reloaded, err = LoadOrCreateIdentity(path)
	if err != nil {
		t.Fatalf("reloading: %v", err)
	}
	if got, _ := reloaded.WANAddr(); got != wanAddr {
		t.Fatalf("the region did not survive a reload")
	}

	// A damaged file is an error, and never a new identity.
	if err := os.WriteFile(path, []byte(`{"version": 1, "node_key": "nope"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateIdentity(path); err == nil {
		t.Fatalf("loading a damaged identity succeeded")
	}
	data, _ = os.ReadFile(path)
	if strings.Contains(string(data), "privkey:") {
		t.Fatalf("a damaged identity was silently replaced")
	}
}

func TestNodeBothInstances(t *testing.T) {
	id, err := LoadOrCreateIdentity(filepath.Join(t.TempDir(), IdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	startWANRelay(t, id)

	// The LAN relay of a device listens on every interface; the loopback
	// address keeps this one to the machine.
	n, err := Start(context.Background(), NodeOptions{
		Identity:  id,
		DataDir:   t.TempDir(),
		RelayAddr: "127.0.0.1:0", STUNAddr: "127.0.0.1:0",
		WAN:         true,
		RetryEvery:  50 * time.Millisecond, // a failure would show fast
		StartBudget: 5 * time.Second,
		Logf:        testLogf(t, "node"),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { n.Close() }) //nolint:errcheck

	// Start returns with the LAN side listening, before the public relay
	// instance is up.
	if ln := n.LANListener(); ln == nil {
		t.Fatalf("Start returned without the LAN tunnel listening")
	}
	lanEcho := serveEcho(t, "lan", n.LANListener())

	ctx, _ := timeoutCtx(t, 20*time.Second)
	wanLn, err := n.ListenWAN(ctx)
	if err != nil {
		t.Fatalf("the public relay instance never listened: %v (last error: %v)", err, n.WANError())
	}
	wanEcho := serveEcho(t, "wan", wanLn)

	derpPort, stunPort := n.RelayPorts()
	if derpPort == 0 || stunPort == 0 {
		t.Fatalf("relay ports %d and %d", derpPort, stunPort)
	}
	wanAddr, err := id.WANAddr()
	if err != nil {
		t.Fatal(err)
	}
	// What a client on the LAN knows: the identity, and where the relay
	// is on the device's LAN address.
	lanAddr, err := RelayAddr(wanAddr, netip.MustParseAddr("127.0.0.1"), derpPort, stunPort, id.DERPCertHash())
	if err != nil {
		t.Fatalf("RelayAddr: %v", err)
	}
	// Fresh clients, as one-shot commands: one per path, several times.
	for _, path := range []struct {
		name, addr, want string
	}{{"public", wanAddr, "wan hello"}, {"lan", lanAddr, "lan hello"}} {
		for i := range 3 {
			ctx, cancel := timeoutCtx(t, 30*time.Second)
			reply, err := dialEchoLine(ctx, path.addr, testLogf(t, fmt.Sprintf("%s-%d", path.name, i)))
			cancel()
			if err != nil {
				t.Fatalf("%s client %d: %v", path.name, i, err)
			}
			if reply != path.want {
				t.Fatalf("%s client %d was answered by %q", path.name, i, reply)
			}
		}
	}

	// A client for each path at the same time, as a local tool racing
	// both: one client per path, each with its own node key.
	type outcome struct {
		reply string
		err   error
	}
	results := make(chan outcome, 2)
	for _, addr := range []string{wanAddr, lanAddr} {
		go func(addr string) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			reply, err := dialEchoLine(ctx, addr, testLogf(t, "racer"))
			results <- outcome{reply, err}
		}(addr)
	}
	answers := map[string]int{}
	for range 2 {
		r := <-results
		if r.err != nil {
			t.Fatalf("racing client: %v", r.err)
		}
		answers[r.reply]++
	}
	if answers["wan hello"] != 1 || answers["lan hello"] != 1 {
		t.Fatalf("the racing clients were answered by %v", answers)
	}

	// Each instance saw its own connections: three one-shot and one racing.
	if got := wanEcho.Load(); got != 4 {
		t.Errorf("the public relay instance accepted %d connections, want 4", got)
	}
	if got := lanEcho.Load(); got != 4 {
		t.Errorf("the LAN tunnel accepted %d connections, want 4", got)
	}

	// Status is what the agent reports and the client stores.
	st := n.Status()
	switch {
	case st.ID != id.ID():
		t.Errorf("Status.ID = %q, want %q", st.ID, id.ID())
	case st.WANAddr != wanAddr:
		t.Errorf("Status.WANAddr differs from the identity's")
	case !st.WANReady:
		t.Log("Status.WANReady is false: the public relay instance has not selected a relay yet")
	case !st.LANReady:
		t.Errorf("Status.LANReady is false")
	case st.DERPPort != derpPort || st.STUNPort != stunPort || st.DERPCert != id.DERPCertHash():
		t.Errorf("Status relay fields are off: %+v", st)
	case st.WANError != "":
		t.Errorf("Status.WANError = %q", st.WANError)
	}
	ci, _ := ParseAddr(tailcat.Addr(st.LANAddr))
	if node := ci.Region[0].Nodes[0]; node.DERPPort != derpPort || node.CertName != "sha256-raw:"+id.DERPCertHash() {
		t.Errorf("Status.LANAddr does not describe the relay: %+v", node)
	}
}

// TestNodeNegatives covers what must not get through: a wrong pre-shared
// key, a relay that is not the device's, and an address that is not one.
func TestNodeNegatives(t *testing.T) {
	id, err := LoadOrCreateIdentity(filepath.Join(t.TempDir(), IdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	startWANRelay(t, id)
	n, err := Start(context.Background(), NodeOptions{
		Identity: id, DataDir: t.TempDir(),
		RelayAddr: "127.0.0.1:0", STUNAddr: "127.0.0.1:0", WAN: true,
		Logf: testLogf(t, "node"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() }) //nolint:errcheck
	ctx, _ := timeoutCtx(t, 20*time.Second)
	wanLn, err := n.ListenWAN(ctx)
	if err != nil {
		t.Fatalf("public relay instance: %v", err)
	}
	echo := serveEcho(t, "wan", wanLn)
	lanEcho := serveEcho(t, "lan", n.LANListener())
	derpPort, stunPort := n.RelayPorts()
	wanAddr, _ := id.WANAddr()
	lanAddr, err := RelayAddr(wanAddr, loopback, derpPort, stunPort, id.DERPCertHash())
	if err != nil {
		t.Fatal(err)
	}

	// The device's keys and relay with another pre-shared key: a client
	// that did not get the pairing string, or guessed.
	ci, _ := ParseAddr(tailcat.Addr(wanAddr))
	ci.PresharedKey = tailcat.NewPresharedKey()
	wrongPSK := string(ci.Addr())

	// Another relay's certificate, where the pin is: the address names a
	// relay that does not hold the pinned certificate.
	stranger := startDERP(t)
	strangerAddr, err := RelayAddr(wanAddr, loopback, stranger.DERPPort(), stranger.STUNPort(), id.DERPCertHash())
	if err != nil {
		t.Fatal(err)
	}

	// Each must fail within its budget. A wrong pre-shared key shows only
	// as a handshake that never completes, and a relay with another
	// certificate only as a connection to it that keeps being retried, so
	// neither can be told from an absent device before the budget ends:
	// which is why a caller gives a path a budget rather than waiting.
	for _, tc := range []struct {
		name, addr string
	}{
		{name: "wrong-pre-shared-key", addr: wrongPSK},
		{name: "relay-with-another-certificate", addr: strangerAddr},
		{name: "not-an-address", addr: "tcnotbase64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := timeoutCtx(t, 7*time.Second)
			started := time.Now()
			_, err := dialEchoLine(ctx, tc.addr, testLogf(t, "client"))
			cancel()
			if err == nil {
				t.Fatalf("a tunnel was established through %s", tc.name)
			}
			t.Logf("refused after %v: %v", time.Since(started).Truncate(time.Millisecond), err)
			if time.Since(started) > 9*time.Second {
				t.Errorf("the attempt took %v, past its budget", time.Since(started))
			}
		})
	}
	// Nothing reached the device through any of them.
	if got := echo.Load() + lanEcho.Load(); got != 0 {
		t.Errorf("%d connections came through that should not have", got)
	}
	// The device is none the worse: the right addresses still work.
	ctx2, cancel2 := timeoutCtx(t, 30*time.Second)
	defer cancel2()
	for _, path := range []struct{ addr, want string }{{wanAddr, "wan hello"}, {lanAddr, "lan hello"}} {
		reply, err := dialEchoLine(ctx2, path.addr, testLogf(t, "client"))
		if err != nil || reply != path.want {
			t.Errorf("after the refusals, a good client: %q, %v", reply, err)
		}
	}
}

// TestNodeWithoutInternet is a device whose LAN has no internet access
// and which has never had any: the public relay map cannot be fetched, so
// the public relay instance never comes up, and the LAN paths are served
// all the same.
func TestNodeWithoutInternet(t *testing.T) {
	id, err := LoadOrCreateIdentity(filepath.Join(t.TempDir(), IdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	// No DERPMap option, and a map URL nothing answers: an error at once,
	// not a hang.
	n, err := Start(context.Background(), NodeOptions{
		Identity: id, DataDir: t.TempDir(),
		RelayAddr: "127.0.0.1:0", STUNAddr: "127.0.0.1:0",
		WAN: true, DERPMapURL: "http://127.0.0.1:1/derpmap.json",
		RetryEvery: 40 * time.Millisecond, StartBudget: 2 * time.Second,
		Logf: testLogf(t, "node"),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { n.Close() }) //nolint:errcheck

	if ln := n.LANListener(); ln == nil {
		t.Fatalf("the LAN tunnel is not listening")
	}
	echo := serveEcho(t, "lan", n.LANListener())
	derpPort, stunPort := n.RelayPorts()

	// The LAN address does not need the public one: a device without a
	// region has no WANAddr, and its LANAddr is what a client gets.
	lanAddr := id.LANAddr(derpPort, stunPort)
	if _, err := ParseAddr(tailcat.Addr(lanAddr)); err != nil {
		t.Fatalf("LANAddr does not parse: %v", err)
	}
	ctx, cancel := timeoutCtx(t, 30*time.Second)
	defer cancel()
	reply, err := dialEchoLine(ctx, lanAddr, testLogf(t, "client"))
	if err != nil || reply != "lan hello" {
		t.Fatalf("LAN tunnel without internet: %q, %v", reply, err)
	}
	if echo.Load() != 1 {
		t.Fatalf("%d connections on the LAN tunnel", echo.Load())
	}

	// The public relay instance keeps failing, says why, and gives up on
	// ListenWAN only when the caller does.
	short, cancelShort := timeoutCtx(t, 700*time.Millisecond)
	defer cancelShort()
	if _, err := n.ListenWAN(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ListenWAN without internet: %v, want the context's error", err)
	}
	if err := n.WANError(); err == nil {
		t.Fatalf("the public relay instance failed without recording why")
	} else if !strings.Contains(err.Error(), "relay map") {
		t.Fatalf("the failure does not name the relay map: %v", err)
	}
	st := n.Status()
	if st.WANAddr != "" || st.WANReady || !st.LANReady || st.WANError == "" {
		t.Errorf("Status without internet: %+v", st)
	}
}

// TestMapFetchOptions is about a device started with nothing but the
// defaults, which name no relay map URL: it has to be asking tailcat for
// tailcat's own map. Passing the empty URL along instead of leaving it out
// had tailcat fetch a URL of nothing, so that no such device ever fetched
// a map, picked a region or came up through the public relays.
func TestMapFetchOptions(t *testing.T) {
	n := &Node{opts: NodeOptions{}}
	urlOption := func(opts []any) (string, bool) {
		for _, o := range opts {
			if u, ok := o.(tailcat.DERPMapURL); ok {
				return string(u), true
			}
		}
		return "", false
	}
	cache := fileMapCache{path: filepath.Join(t.TempDir(), DERPMapFile)}
	opts := n.mapFetchOptions(cache)
	if url, ok := urlOption(opts); ok {
		t.Errorf("with no URL in the options, tailcat was given %q: it takes that as an address, not as its own", url)
	}
	if len(opts) != 2 {
		t.Errorf("options = %+v, want the server mode and the cache", opts)
	}
	n.opts.DERPMapURL = "http://127.0.0.1:1/derpmap.json"
	if url, ok := urlOption(n.mapFetchOptions(cache)); !ok || url != n.opts.DERPMapURL {
		t.Errorf("a URL of one's own was not passed on: %q, %v", url, ok)
	}
	// Without a directory to keep it in there is no cache, and a nil one
	// is not an option: tailcat refuses an option of no type.
	for _, o := range n.mapFetchOptions(nil) {
		if o == nil {
			t.Error("a nil cache was passed as an option")
		}
	}
}

// TestNodeWithDefaultRelayMap is a device's first start with internet
// access and nothing but the default options: no relay map URL, no region
// yet. It fetches tailcat's own map, picks a region and keeps it, and comes
// up through the public relays. It is opt-in, since it leaves the loopback.
func TestNodeWithDefaultRelayMap(t *testing.T) {
	if os.Getenv("TAILPAW_TEST_PUBLIC_DERP") == "" {
		t.Skip("set TAILPAW_TEST_PUBLIC_DERP=1 to use Tailscale's public relays")
	}
	dir := t.TempDir()
	id, err := LoadOrCreateIdentity(filepath.Join(dir, IdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	n, err := Start(context.Background(), NodeOptions{
		Identity: id, DataDir: dir, WAN: true,
		RetryEvery: time.Second, StartBudget: 40 * time.Second,
		Logf: testLogf(t, "node"),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { n.Close() }) //nolint:errcheck

	ctx, cancel := timeoutCtx(t, 90*time.Second)
	defer cancel()
	ln, err := n.ListenWAN(ctx)
	if err != nil {
		t.Fatalf("the public relay instance did not come up with the default options: %v (its last error: %v)", err, n.WANError())
	}
	defer ln.Close()
	st := n.Status()
	for !st.WANReady && ctx.Err() == nil {
		time.Sleep(50 * time.Millisecond)
		st = n.Status()
	}
	// The address is a credential, so only its length is logged.
	t.Logf("up with the default options %v after Start: region %s, ready %v, address of %d bytes", time.Since(started).Round(time.Millisecond), regionCode(t, id), st.WANReady, len(st.WANAddr))
	if st.WANAddr == "" || !st.WANReady || st.WANError != "" {
		t.Errorf("Status = %+v", st)
	}
	// What it picked is kept, with the map it picked it from: the next
	// start needs no internet for this.
	if _, err := os.Stat(filepath.Join(dir, DERPMapFile)); err != nil {
		t.Errorf("the relay map was not kept in %s: %v", dir, err)
	}
	kept, err := LoadOrCreateIdentity(filepath.Join(dir, IdentityFile))
	if err != nil || kept.WANRegion() == nil || kept.WANRegion().RegionID != id.WANRegion().RegionID {
		t.Errorf("the region was not kept in the identity: %v", err)
	}
}

func regionCode(t *testing.T, id *Identity) string {
	t.Helper()
	if r := id.WANRegion(); r != nil {
		return r.RegionCode
	}
	return "none"
}

// TestNodePicksRegion is a device's first start with internet access: it
// has no region yet and takes the one the options name from the relay
// map, then keeps it.
func TestNodePicksRegion(t *testing.T) {
	id, err := LoadOrCreateIdentity(filepath.Join(t.TempDir(), IdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	relay := startDERP(t)
	region := relay.Region(loopback)
	dm := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{region.RegionID: region}}
	dataDir := t.TempDir()
	n, err := Start(context.Background(), NodeOptions{
		Identity: id, DataDir: dataDir,
		RelayAddr: "127.0.0.1:0", STUNAddr: "127.0.0.1:0",
		WAN: true, DERPMap: dm, RegionID: int(region.RegionID),
		Logf: testLogf(t, "node"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() }) //nolint:errcheck
	ctx, cancel := timeoutCtx(t, 20*time.Second)
	defer cancel()
	ln, err := n.ListenWAN(ctx)
	if err != nil {
		t.Fatalf("the public relay instance: %v", err)
	}
	echo := serveEcho(t, "wan", ln)
	wanAddr, err := id.WANAddr()
	if err != nil {
		t.Fatalf("the device has no public address after choosing a region: %v", err)
	}
	reply, err := dialEchoLine(ctx, wanAddr, testLogf(t, "client"))
	if err != nil || reply != "wan hello" {
		t.Fatalf("public path after choosing a region: %q, %v", reply, err)
	}
	// The region is the device's from now on.
	reloaded, err := LoadOrCreateIdentity(id.path)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := reloaded.WANAddr(); got != wanAddr {
		t.Fatalf("the chosen region was not saved")
	}
	// A second node, as the next start, needs no relay map at all.
	n.Close() //nolint:errcheck
	again, err := Start(context.Background(), NodeOptions{
		Identity: reloaded, DataDir: dataDir,
		WAN: true,
		// No map and no way to fetch one: the fixed region is enough.
		DERPMapURL: "http://127.0.0.1:1/derpmap.json",
		Logf:       testLogf(t, "node2"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { again.Close() }) //nolint:errcheck
	ctx2, cancel2 := timeoutCtx(t, 20*time.Second)
	defer cancel2()
	ln2, err := again.ListenWAN(ctx2)
	if err != nil {
		t.Fatalf("the public relay instance without a relay map: %v", err)
	}
	echo2 := serveEcho(t, "wan2", ln2)
	reply, err = dialEchoLine(ctx2, wanAddr, testLogf(t, "client2"))
	if err != nil || reply != "wan2 hello" || echo2.Load() != 1 {
		t.Fatalf("public path with the fixed region: %q, %v", reply, err)
	}
	if echo.Load() != 1 {
		t.Errorf("the closed node's listener still answered")
	}
}

// TestNodeLANOnly is a device that serves the LAN tunnel and no public
// relay at all, and one that serves neither.
func TestNodeLANOnly(t *testing.T) {
	id, err := LoadOrCreateIdentity(filepath.Join(t.TempDir(), IdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	n, err := Start(context.Background(), NodeOptions{
		Identity: id, DataDir: t.TempDir(),
		RelayAddr: "127.0.0.1:0", STUNAddr: "127.0.0.1:0",
		Logf: testLogf(t, "node"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() }) //nolint:errcheck
	if ln := n.LANListener(); ln == nil {
		t.Fatal("the LAN tunnel is not listening")
	}
	serveEcho(t, "lan", n.LANListener())
	derpPort, stunPort := n.RelayPorts()
	ctx, cancel := timeoutCtx(t, 30*time.Second)
	defer cancel()
	reply, err := dialEchoLine(ctx, id.LANAddr(derpPort, stunPort), testLogf(t, "client"))
	if err != nil || reply != "lan hello" {
		t.Fatalf("LAN tunnel: %q, %v", reply, err)
	}
	st := n.Status()
	if st.WANAddr != "" || st.WANReady || st.WANError == "" || !st.LANReady {
		t.Errorf("Status of a LAN-only node: %+v", st)
	}
	short, cancelShort := timeoutCtx(t, 300*time.Millisecond)
	defer cancelShort()
	if _, err := n.ListenWAN(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("ListenWAN on a node with no public relay: %v", err)
	}

	// Nothing but the identity: no relay, no listener, still an ID.
	bare, err := Start(context.Background(), NodeOptions{Identity: id, Logf: testLogf(t, "bare")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bare.Close() }) //nolint:errcheck
	if bare.LANListener() != nil {
		t.Errorf("a node without a relay has a LAN listener")
	}
	if derp, stun := bare.RelayPorts(); derp != 0 || stun != 0 {
		t.Errorf("a node without a relay reports ports %d and %d", derp, stun)
	}
	if st := bare.Status(); st.ID != id.ID() || st.LANAddr != "" || st.LANReady {
		t.Errorf("Status of a bare node: %+v", st)
	}
	if err := bare.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	bare.Close() //nolint:errcheck // twice is fine
}

// TestRelayMapCache is what keeps a device starting without internet
// access: the relay map it fetched once is read from the data directory
// when the server cannot be reached.
func TestRelayMapCache(t *testing.T) {
	id, err := LoadOrCreateIdentity(filepath.Join(t.TempDir(), IdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	relay := startDERP(t)
	region := relay.Region(loopback)
	dm := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{region.RegionID: region}}
	dmJSON, err := json.Marshal(dm)
	if err != nil {
		t.Fatal(err)
	}
	var served atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Add(1)
		if got := r.Header.Get("Tailcat-Mode"); got != "server" {
			t.Errorf("Tailcat-Mode = %q, want the server hint", got)
		}
		w.Header().Set("Etag", "\"v1\"")
		w.Write(dmJSON) //nolint:errcheck // a test server
	}))
	defer server.Close()
	dataDir := t.TempDir()
	cfg := NodeOptions{Identity: id, DataDir: dataDir, WAN: true, RegionID: int(region.RegionID), DERPMapURL: server.URL, Logf: testLogf(t, "node")}
	startAndServe := func(cfg NodeOptions) net.Listener {
		t.Helper()
		n, err := Start(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		t.Cleanup(func() { n.Close() }) //nolint:errcheck
		ctx, cancel := timeoutCtx(t, 20*time.Second)
		defer cancel()
		ln, err := n.ListenWAN(ctx)
		if err != nil {
			t.Fatalf("the public relay instance: %v", err)
		}
		return ln
	}
	startAndServe(cfg)
	if served.Load() != 1 {
		t.Fatalf("the relay map was requested %d times, want 1", served.Load())
	}
	if _, err := os.Stat(filepath.Join(dataDir, DERPMapFile)); err != nil {
		t.Fatalf("the relay map was not cached: %v", err)
	}
	// What is kept beside the map says which server it came from.
	raw, _ := os.ReadFile(filepath.Join(dataDir, derpMapETagFile))
	var rec mapCacheRecord
	if json.Unmarshal(raw, &rec) != nil || rec.URL != server.URL || rec.ETag != "\"v1\"" {
		t.Errorf("kept beside the cached map: %s, want the URL %q and the ETag \"v1\"", raw, server.URL)
	}

	// The next start, by a device that still has no region, with the map
	// server gone: the cached map is enough.
	server.Close()
	id2, err := LoadOrCreateIdentity(filepath.Join(t.TempDir(), IdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Identity, cfg.DERPMapURL = id2, server.URL
	startAndServe(cfg)
	if served.Load() != 1 {
		t.Errorf("a dead map server was answered %d times", served.Load()-1)
	}
	if addr, err := id2.WANAddr(); err != nil || addr == "" {
		t.Errorf("the second device has no public address: %v", err)
	}
}

// TestRelayMapCacheIsPerURL: tailcat asks the cache per URL, so the map of
// one map server is no answer for another. The cache kept one file for
// every URL, and a device with a relay map of its own, starting on a data
// directory that held the public server's, was served through the public
// relays for as long as that map was fresh.
func TestRelayMapCacheIsPerURL(t *testing.T) {
	const own = "http://127.0.0.1:1/relay-of-my-own.json"
	marshal := func(dm *tailcfg.DERPMap) []byte {
		data, err := json.Marshal(dm)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	publicJSON := marshal(&tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: {RegionID: 1, RegionCode: "public-1"}}})
	ownJSON := marshal(&tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		2: {RegionID: 2, RegionCode: "own-2"}}})
	cache := fileMapCache{path: filepath.Join(t.TempDir(), DERPMapFile)}

	// A map cached for the public server is that server's alone.
	if err := cache.Put(tailcat.DefaultDERPMapURL, publicJSON, `"public-v1"`); err != nil {
		t.Fatal(err)
	}
	if data, etag, _, ok := cache.Get(tailcat.DefaultDERPMapURL); !ok || string(data) != string(publicJSON) || etag != `"public-v1"` {
		t.Fatalf("the map cached for the public server is not read back for it: ok %v, etag %q", ok, etag)
	}
	if _, _, _, ok := cache.Get(own); ok {
		t.Fatal("the map of the public server was handed out for a URL of one's own")
	}
	// Through tailcat itself: asked for a map of one's own with the server
	// gone, the public map is not passed off as it.
	n := &Node{opts: NodeOptions{DERPMapURL: own}}
	if got, err := tailcat.FetchDERPMap(context.Background(), n.mapFetchOptions(cache)...); err == nil {
		t.Fatalf("a fetch for a relay of one's own came back with another server's map: %+v", got)
	}

	// A map of one's own is read back for its URL. There is room for one
	// map, and the public one's gave way to it.
	if err := cache.Put(own, ownJSON, `"own-v1"`); err != nil {
		t.Fatal(err)
	}
	if data, etag, _, ok := cache.Get(own); !ok || string(data) != string(ownJSON) || etag != `"own-v1"` {
		t.Fatalf("the map cached for a relay of one's own is not read back for it: ok %v, etag %q", ok, etag)
	}
	if _, _, _, ok := cache.Get(tailcat.DefaultDERPMapURL); ok {
		t.Fatal("a map of one's own was handed out for the public server's URL")
	}

	// A record from before the URL was kept with it says whose map it is
	// beside: it is no one's.
	if err := os.WriteFile(cache.recordPath(), []byte(`"v1"`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{own, tailcat.DefaultDERPMapURL} {
		if _, _, _, ok := cache.Get(url); ok {
			t.Errorf("a map whose URL was never kept was handed out for %s", url)
		}
	}
}

// TestNodeCloseWhileStarting closes a node while its public relay instance
// is still being started: nothing may be left running, and nothing may
// panic.
func TestNodeCloseWhileStarting(t *testing.T) {
	id, err := LoadOrCreateIdentity(filepath.Join(t.TempDir(), IdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	n, err := Start(context.Background(), NodeOptions{
		Identity: id, DataDir: t.TempDir(),
		RelayAddr: "127.0.0.1:0", STUNAddr: "127.0.0.1:0",
		WAN: true, DERPMapURL: "http://127.0.0.1:1/derpmap.json",
		RetryEvery: 10 * time.Millisecond, StartBudget: time.Second,
		Logf: testLogf(t, "node"),
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond) // a few failed attempts
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := timeoutCtx(t, time.Second)
	defer cancel()
	if _, err := n.ListenWAN(ctx); err == nil {
		t.Fatalf("ListenWAN on a closed node succeeded")
	}
	time.Sleep(60 * time.Millisecond) // a retry that must not start anything
	n.mu.Lock()
	wan, lan, relay := n.wan, n.lan, n.relay
	n.mu.Unlock()
	if wan != nil || lan != nil || relay != nil {
		t.Errorf("something survived Close: wan=%v lan=%v relay=%v", wan != nil, lan != nil, relay != nil)
	}
}

// regionForTest is the relay's region over loopback.
func (n *Node) regionForTest() *tailcfg.DERPRegion {
	derp, stun := n.RelayPorts()
	return LANRegion(loopback, derp, stun, n.id.DERPCertHash())
}

// runtimeSupportsPermissions reports whether file modes are enforced here.
func runtimeSupportsPermissions() bool { return runtime.GOOS != "windows" }
