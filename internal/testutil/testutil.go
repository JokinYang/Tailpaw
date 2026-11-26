// Package testutil runs a real agent, with its relays and its discovery
// responder, for the tests of the packages that reach devices: client, cli
// and mcp. Everything listens on the loopback interface with a port the
// system picks, so nothing here leaves the machine or needs a firewall
// rule, and two tests never collide.
//
// A test package that uses it puts this in its TestMain, since the agent
// links the tunnel, whose network stack would otherwise probe the real
// network:
//
//	func TestMain(m *testing.M) { testutil.Main(m) }
package testutil

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"tailpaw/internal/agent"
	"tailpaw/internal/client"
	"tailpaw/internal/clients"
	"tailpaw/internal/discover"
	"tailpaw/internal/pairing"
	"tailpaw/internal/protocol"
	"tailpaw/internal/tunnel"
	"tailpaw/internal/tunnel/tunneltest"
)

// Main is a TestMain body for a package whose tests start a device.
func Main(m *testing.M) { tunneltest.Main(m) }

// netipLoopback is the loopback address, as the tunnel layer wants it.
var netipLoopback = netip.MustParseAddr("127.0.0.1")

// Options say what a started device serves. The zero value serves nothing
// but the control channel; name the paths the test needs.
type Options struct {
	// Name is the device's name. Empty means "bench-01".
	Name string
	// DataDir is where the agent keeps its data. Empty means a directory
	// made for the test.
	DataDir string
	// SSH serves SSH directly, on the loopback interface.
	SSH bool
	// Relay runs the embedded LAN relay, which makes the LAN tunnel.
	Relay bool
	// WANRelay runs a second relay that stands in for the public one, on
	// the loopback interface, fixes it as the device's public relay region
	// and has the device serve through it. Nothing leaves the machine; the
	// public path is exercised whole all the same.
	WANRelay bool
	// Discovery answers LAN discovery probes, on the loopback interface.
	Discovery bool
	// SSHAt is where direct SSH is served, as "host:port", for a device
	// that stands where another one was: on another address, keeping that
	// one's port and identity (DataDir). Empty means the loopback
	// interface and a free port.
	SSHAt string
	// DiscoveryPort is the UDP port to answer them on: zero lets the
	// system pick one. A real client that cannot be told the port, as one
	// started as its own process, needs the usual one.
	DiscoveryPort int
	// Version is the agent's version string. Empty means "0.1.0-test".
	Version string
}

// Device is an agent started for a test, with what it serves. It is
// stopped when the test ends.
type Device struct {
	Agent   *agent.Agent
	DataDir string
	// WANRelay is the relay standing in for the public one, when there is
	// one.
	WANRelay *tunnel.EmbeddedDERP

	t       *testing.T
	name    string
	sshAddr string
	disc    *net.UDPAddr

	cancel context.CancelFunc
	done   chan struct{}
}

// StartDevice starts an agent and returns once it serves what opt asked
// for. The agent's client store starts empty: no key is enrolled.
func StartDevice(t *testing.T, opt Options) *Device {
	t.Helper()
	dir := opt.DataDir
	if dir == "" {
		dir = t.TempDir()
	}
	name := opt.Name
	if name == "" {
		name = "bench-01"
	}
	version := opt.Version
	if version == "" {
		version = "0.1.0-test"
	}

	d := &Device{t: t, DataDir: dir, name: name, done: make(chan struct{})}
	if opt.WANRelay {
		// The region is fixed before the agent loads its identity, as a
		// device's first start with internet access has it.
		id, err := tunnel.LoadOrCreateIdentity(filepath.Join(dir, tunnel.IdentityFile))
		if err != nil {
			t.Fatalf("identity: %v", err)
		}
		d.WANRelay, err = tunnel.StartEmbeddedDERP(context.Background(), tunnel.DERPConfig{
			DERPAddr: "127.0.0.1:0", STUNAddr: "127.0.0.1:0",
		})
		if err != nil {
			t.Fatalf("public relay stand-in: %v", err)
		}
		if err := id.SetWANRegion(d.WANRelay.Region(netipLoopback)); err != nil {
			t.Fatalf("fixing the region: %v", err)
		}
	}
	t.Cleanup(func() {
		if d.cancel != nil {
			d.cancel()
			<-d.done
		}
		if d.WANRelay != nil {
			d.WANRelay.Close() //nolint:errcheck // stopping
		}
	})

	cfg := agent.Config{
		DataDir: dir, Name: name, Version: version,
		SSHPort: -1, DiscoverPort: -1,
	}
	if opt.SSH {
		cfg.SSHBind, cfg.SSHPort = opt.SSHAt, 0
		if cfg.SSHBind == "" {
			cfg.SSHBind = "127.0.0.1:0"
		}
	}
	if opt.Relay {
		cfg.RelayAddr, cfg.STUNAddr = "127.0.0.1:0", "127.0.0.1:0"
	}
	if opt.WANRelay {
		cfg.WAN = true
	}
	if opt.Discovery {
		cfg.DiscoverBind, cfg.DiscoverPort = "127.0.0.1", opt.DiscoveryPort
	}
	a, err := agent.New(cfg)
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	d.Agent = a
	ctx, cancel := context.WithCancel(context.Background())
	d.cancel = cancel
	go func() {
		a.Run(ctx) //nolint:errcheck // a failure shows as nothing listening
		close(d.done)
	}()
	deadline := time.Now().Add(20 * time.Second)
	for {
		d.sshAddr, d.disc = "", nil
		if addr := a.Addr(); addr != nil {
			d.sshAddr = addr.String()
		}
		if addr := a.DiscoverAddr(); addr != nil {
			d.disc, _ = net.ResolveUDPAddr("udp", addr.String())
		}
		ready := (!opt.SSH || d.sshAddr != "") && (!opt.Discovery || d.disc != nil)
		if _, err := os.Stat(filepath.Join(dir, agent.ControlFile)); err == nil && ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the agent did not start serving")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return d
}

// SSHAddr is where the device serves SSH directly, "" when it does not.
func (d *Device) SSHAddr() string { return d.sshAddr }

// DiscoverPort is the UDP port discovery probes are answered on, 0 when
// they are not.
func (d *Device) DiscoverPort() int {
	if d.disc == nil {
		return 0
	}
	return d.disc.Port
}

// Name is the device's name.
func (d *Device) Name() string { return d.name }

// Stop ends the device's agent, as its process going away would. It is
// safe to call more than once; the cleanup still registered runs into a
// device that is already stopped.
func (d *Device) Stop() {
	if d.cancel != nil {
		d.cancel()
		<-d.done
		d.cancel = nil
	}
}

// HostKey is the device's SSH host key fingerprint.
func (d *Device) HostKey() string { return d.Agent.HostKeyFingerprint() }

// Control connects to the running agent's control channel, as its command
// line does. The connection is closed when the test ends.
func (d *Device) Control() *protocol.Conn {
	d.t.Helper()
	conn, err := agent.DialControl(d.DataDir)
	if err != nil {
		d.t.Fatalf("control channel: %v", err)
	}
	d.t.Cleanup(func() { conn.Close() }) //nolint:errcheck // done with it
	return conn
}

// controlCall is a typed control call that must succeed.
func controlCall[Req, Res any](d *Device, conn *protocol.Conn, method string, req Req) Res {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var res Res
	if err := conn.Call(ctx, method, req, &res); err != nil {
		d.t.Fatalf("%s: %v", method, err)
	}
	return res
}

// Confirmations is what a device that confirms keys on its console is
// asked, as `tailpaw agent pair` shows it to the person there.
type Confirmations struct {
	C chan agent.ControlConfirmRequest
}

// OpenPairing opens a pairing window on the device, as `tailpaw agent
// pair` does, and returns the code. With yes, every key that presents the
// code is enrolled. Without, the device asks before it enrolls a key: each
// request goes to the returned channel, and is approved once the test has
// received it from there, which is what the person at the device does by
// answering the prompt. The control connection that answers stays open
// until the test ends, and the window with it.
func (d *Device) OpenPairing(yes bool) (string, *Confirmations) {
	d.t.Helper()
	if yes {
		return d.openPairing(agent.ControlPairRequest{Minutes: 10, Yes: true}), nil
	}
	conf := &Confirmations{C: make(chan agent.ControlConfirmRequest, 8)}
	code := d.OpenPairingAnswering(func(req agent.ControlConfirmRequest) bool {
		conf.C <- req
		return true
	})
	return code, conf
}

// OpenPairingAnswering opens a pairing window whose console answers each
// key with answer, and returns the code.
func (d *Device) OpenPairingAnswering(answer func(agent.ControlConfirmRequest) bool) string {
	d.t.Helper()
	return d.openPairing(agent.ControlPairRequest{Minutes: 10}, answer)
}

// openPairing opens a window over a control connection of the device's
// own, which answers requests to confirm a key through the handler when
// there is one.
func (d *Device) openPairing(req agent.ControlPairRequest, handler ...func(agent.ControlConfirmRequest) bool) string {
	d.t.Helper()
	conn := d.Control()
	if len(handler) > 0 {
		answer := handler[0]
		conn.Handle(agent.MethodConfirmEnroll, func(_ context.Context, raw json.RawMessage) (any, error) {
			var req agent.ControlConfirmRequest
			if err := protocol.DecodeParams(raw, &req); err != nil {
				return nil, err
			}
			return agent.ControlConfirmResult{Approved: answer(req)}, nil
		})
	}
	return controlCall[agent.ControlPairRequest, agent.ControlPairResult](d, conn, agent.MethodAgentPair, req).Code
}

// PairingString is the device's pairing string, as `tailpaw agent pair`
// shows it. It is empty while the device has no relay address, since it
// has picked no public relay. It is put together from what the agent says
// about itself, and opens no pairing window: a window approves keys, and
// a test that is not about one should not have one open behind its back.
func (d *Device) PairingString() string {
	d.t.Helper()
	conn := d.Control()
	st := controlCall[agent.ControlPairRequest, agent.ControlStatus](d, conn, agent.MethodAgentStatus, agent.ControlPairRequest{})
	info := pairing.Info{
		Name: st.Name, Addr: tailcat.Addr(st.Device.Tunnel.WANAddr), HostKey: st.HostKey,
		SSHPort: st.Device.LAN.SSHPort, DERPPort: st.Device.LAN.DERPPort, STUNPort: st.Device.LAN.STUNPort,
		DERPCert: st.Device.Tunnel.DERPCert,
	}
	if info.Addr == "" || info.Validate() != nil {
		return ""
	}
	return pairing.Encode(info)
}

// Revoke removes the client called name from the device. The device stays
// paired: an unknown key through a tunnel is still refused.
func (d *Device) Revoke(name string) {
	d.t.Helper()
	conn := d.Control()
	controlCall[agent.ControlRevokeRequest, agent.ControlRevokeResult](d, conn, agent.MethodAgentRevoke, agent.ControlRevokeRequest{Name: name})
}

// ResetPairing forgets every client and starts the device over, as if
// nobody had ever paired with it.
func (d *Device) ResetPairing() {
	d.t.Helper()
	conn := d.Control()
	controlCall[agent.ControlRevokeRequest, agent.ControlRevokeResult](d, conn, agent.MethodAgentRevoke, agent.ControlRevokeRequest{All: true})
}

// Clients is who the device has enrolled.
func (d *Device) Clients() []clients.Client {
	d.t.Helper()
	conn := d.Control()
	res := controlCall[agent.ControlClientsRequest, agent.ControlClientsResult](d, conn, agent.MethodAgentClients, agent.ControlClientsRequest{})
	return res.Clients
}

// NewClient opens a local tool whose data is kept for the test, and which
// looks for devices where the given ones answer probes.
func NewClient(t *testing.T, devices ...*Device) *client.Client {
	t.Helper()
	// Only the loopback is probed: the devices of tests answer there, and
	// a probe from one of the machine's real interfaces is a broadcast on
	// that network, and on Windows a firewall prompt for whoever runs the
	// test.
	cfg := client.Config{DataDir: t.TempDir(), DiscoverInterfaces: discover.LoopbackOnly}
	for _, d := range devices {
		if p := d.DiscoverPort(); p != 0 {
			cfg.DiscoverPort = p
		}
	}
	c, err := client.Open(cfg)
	if err != nil {
		t.Fatalf("client.Open: %v", err)
	}
	return c
}

// Find looks for the device on the LAN and returns what it announced.
// It fails the test when nobody answers.
func Find(t *testing.T, c *client.Client, d *Device) client.Discovered {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	found, err := c.Discover(ctx)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	for _, f := range found {
		if f.Device.Name == d.Name() {
			return f
		}
	}
	t.Fatalf("discover did not find %s: %+v", d.Name(), found)
	return client.Discovered{}
}
