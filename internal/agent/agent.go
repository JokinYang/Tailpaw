package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	gliderssh "github.com/tailscale/gliderssh"
	"golang.org/x/crypto/ssh"

	"tailpaw/internal/audit"
	"tailpaw/internal/clients"
	"tailpaw/internal/discover"
	"tailpaw/internal/protocol"
	"tailpaw/internal/shellrun"
	"tailpaw/internal/sshserver"
	"tailpaw/internal/tasks"
	"tailpaw/internal/tunnel"
)

// Defaults for Config fields left at zero.
const (
	DefaultInlineBytes = 64 << 10 // per stream in an inline result
	// MaxInlineBytes is the most each stream may contribute to an inline
	// result, which is the two of them in one frame. The protocol drops
	// any frame over 1 MiB, and base64 makes data four thirds larger, so
	// two streams of 384 KiB would be a megabyte and a half of JSON: a
	// response too big to send, whose caller would wait for a timeout
	// that says nothing. 320 KiB each leaves room for the rest.
	MaxInlineBytes = 320 << 10

	// DefaultRelayPort is the embedded LAN relay's TCP and UDP port. The
	// command line listens on it; the agent itself is told where to listen.
	DefaultRelayPort = 47475

	// enrollConfirmTimeout is how long a key asking to enroll waits for
	// the device's answer.
	enrollConfirmTimeout = 90 * time.Second
)

// Config configures an Agent.
type Config struct {
	// DataDir holds the identity, the enrolled clients, the audit log and
	// the tasks' output. It is created when needed.
	DataDir string
	// Name is what the device is called. Empty means the host name.
	Name    string
	Version string

	// SSHBind is the local address to serve SSH on directly, "host:port".
	// Empty means every interface, with the port SSHPort.
	SSHBind string
	// SSHPort is the TCP port of the direct SSH listener on the LAN. Zero
	// lets the system pick one; below zero turns the listener off.
	SSHPort int

	// RelayAddr and STUNAddr are the TCP and the UDP listen address of
	// the embedded LAN relay, through which the device is reachable on
	// its LAN without serving SSH on the wire: "0.0.0.0:47475" for both.
	// An empty RelayAddr turns the relay, and with it the LAN tunnel, off.
	// Tests bind both to "127.0.0.1:0".
	RelayAddr string
	STUNAddr  string
	// WAN serves the device through Tailscale's public relays too, which
	// is what makes it reachable from other networks. It is started last
	// and in the background (see tunnel.Node).
	WAN bool
	// DERPMapURL fetches the public relay map from elsewhere than
	// tailcat's server, for a relay of one's own.
	DERPMapURL string
	// RegionID fixes the public relay region to the one with this ID
	// instead of the one the device picked for itself.
	RegionID int

	// DiscoverPort is the UDP port that answers LAN discovery probes. Zero
	// lets the system pick one; below zero turns discovery off.
	DiscoverPort int
	// DiscoverBind is the network address to answer probes on. Empty
	// means every interface, which broadcasts need.
	DiscoverBind string
	// DiscoverMode says which probes are answered. Empty means open.
	DiscoverMode discover.Mode
	// DiscoverMulticast also answers multicast probes. Off by default.
	DiscoverMulticast bool

	// DefaultShell runs the commands of ordinary SSH sessions. Empty
	// means shellrun.Default.
	DefaultShell string
	// HandshakeTimeout bounds the SSH handshake. Zero means 15 seconds.
	HandshakeTimeout time.Duration
	// Limits bound the tasks. Zero fields take tasks' defaults.
	Limits tasks.Limits
	// MaxInlineBytes caps what each stream contributes to an inline result.
	// Zero means DefaultInlineBytes.
	MaxInlineBytes int

	// Logf receives the agent's own diagnostics. Nil discards them.
	// They are kept for `tailpaw agent logs` either way.
	Logf func(format string, args ...any)
	// Debugf receives the tunnel's and the network stack's diagnostics,
	// which are many. Nil keeps them for `tailpaw agent logs` only.
	Debugf func(format string, args ...any)

	// Serving is called once, when the agent serves: its listeners are
	// up, and nothing is left but to wait for the end. It is called on a
	// goroutine of Run's, and must not block: Run waits for it. The agent
	// as a Windows service has its manager told it runs then, and not
	// before, so that a service listed as running serves.
	Serving func()
}

// Agent is the device side of Tailpaw.
type Agent struct {
	cfg       Config
	logf      func(format string, args ...any)
	debugf    func(format string, args ...any)
	logs      *logRing
	name      string
	hostKey   ssh.Signer
	audit     *audit.Logger
	clients   *clients.Store
	tasks     *tasks.Registry
	ssh       *sshserver.Server
	inlineMax int64
	identity  *tunnel.Identity

	mu   sync.Mutex
	addr net.Addr
	ctrl *control
	// responder answers LAN discovery probes; nil when discovery is off.
	responder *discover.Responder
	discover  net.Addr
	// node is the tunnel layer once Run has started it, and nil before
	// and after.
	node *tunnel.Node
	// stop ends a running agent; nil when it is not running.
	stop context.CancelFunc
}

// New prepares an agent. It listens nowhere until Run.
func New(cfg Config) (*Agent, error) {
	if cfg.DataDir == "" {
		return nil, errors.New("agent: DataDir is required")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("agent: data directory: %w", err)
	}
	if cfg.DiscoverMode != "" && cfg.DiscoverMode != discover.ModeOpen && cfg.DiscoverMode != discover.ModeHidden && cfg.DiscoverMode != discover.ModeOff {
		return nil, fmt.Errorf("agent: discovery mode %q: want open, hidden or off", cfg.DiscoverMode)
	}
	logs := newLogRing(logRingLines)
	logf := logs.add(cfg.Logf)
	name := cfg.Name
	if name == "" {
		if host, err := os.Hostname(); err == nil {
			name = strings.Split(host, ".")[0]
		}
	}
	if err := clients.ValidName(name); err != nil {
		return nil, fmt.Errorf("agent: device name: %w", err)
	}
	hostKey, err := sshserver.LoadOrGenerateHostKey(filepath.Join(cfg.DataDir, "ssh_host_ed25519_key"))
	if err != nil {
		return nil, err
	}
	auditLog, err := audit.Open(filepath.Join(cfg.DataDir, "audit.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("agent: audit log: %w", err)
	}
	store, err := clients.Open(filepath.Join(cfg.DataDir, "clients.json"))
	if err != nil {
		return nil, err
	}
	registry, err := tasks.NewRegistry(filepath.Join(cfg.DataDir, "tasks"), cfg.Limits)
	if err != nil {
		return nil, err
	}
	// Rare, and then worth a line in two places: a task whose process
	// could not be put in the job goes on record while it runs, since
	// ending it later leaves whatever it started.
	registry.Degraded = func(task *tasks.Task) {
		logf("agent %s: task %s could not be put in the job: ending it reaches its main process alone", name, task.ID())
		auditLog.Log(audit.Event{Type: "task", Task: string(task.ID()),
			Detail: "the process could not be put in the job: ending this task reaches its main process alone, and not what it starts"}) //nolint:errcheck // the logger keeps its first error
	}
	identity, err := tunnel.LoadOrCreateIdentity(filepath.Join(cfg.DataDir, tunnel.IdentityFile))
	if err != nil {
		return nil, err
	}
	inlineMax := int64(cfg.MaxInlineBytes)
	if inlineMax <= 0 {
		inlineMax = DefaultInlineBytes
	}
	inlineMax = min(inlineMax, MaxInlineBytes)

	a := &Agent{
		cfg: cfg, logf: logf, debugf: logs.add(cfg.Debugf), logs: logs, name: name, hostKey: hostKey,
		audit: auditLog, clients: store, tasks: registry, inlineMax: inlineMax, identity: identity,
	}
	sshServer, err := sshserver.New(sshserver.Options{
		HostKey:          hostKey,
		Clients:          store,
		Audit:            auditLog,
		Version:          "Tailpaw_" + a.version(),
		DefaultShell:     shellrun.Shell(cfg.DefaultShell),
		Tailpaw:          a.tailpawSubsystem,
		HandshakeTimeout: cfg.HandshakeTimeout,
		// Which node asked is the one thing a tunnel connection says about
		// itself; it goes to the audit trail.
		PeerKey: a.peerKey,
		// A key that arrives through a tunnel with the pairing string but
		// without a place on the device is enrolled only on the device's
		// say-so: its console confirms the key, or the window was opened
		// to approve every key that comes with the string.
		ApproveEnroll: a.approveEnroll,
		Logf:          logf,
	})
	if err != nil {
		return nil, err
	}
	a.ssh = sshServer
	return a, nil
}

// peerKey names the tunnel node a connection came from, when a tunnel did.
func (a *Agent) peerKey(c net.Conn) (string, bool) {
	a.mu.Lock()
	node := a.node
	a.mu.Unlock()
	if node == nil {
		return "", false
	}
	return node.PeerKey(c)
}

// approveEnroll asks whoever decides on the device about a key that wants
// to enroll through a tunnel. The caller is an SSH connection waiting for
// its first session, so the answer comes within a bounded time.
func (a *Agent) approveEnroll(req clients.EnrollRequest) bool {
	ctx, cancel := context.WithTimeout(context.Background(), enrollConfirmTimeout)
	defer cancel()
	return a.clients.DecideEnroll(ctx, req) == clients.EnrollApproved
}

func (a *Agent) version() string {
	if a.cfg.Version == "" {
		return "dev"
	}
	return a.cfg.Version
}

// Name is the device's name.
func (a *Agent) Name() string { return a.name }

// HostKeyFingerprint is the SSH host key's fingerprint, "SHA256:…".
func (a *Agent) HostKeyFingerprint() string {
	return ssh.FingerprintSHA256(a.hostKey.PublicKey())
}

// Addr is the address of the direct SSH listener, once Run has started it.
func (a *Agent) Addr() net.Addr {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.addr
}

// Stop ends a running agent: Run returns once everything is shut down. It
// does nothing when the agent is not running.
func (a *Agent) Stop() {
	a.mu.Lock()
	stop := a.stop
	a.mu.Unlock()
	if stop != nil {
		stop()
	}
}

// Tunnel is the device's tunnel layer: nil before Run has started it and
// after Close.
func (a *Agent) Tunnel() *tunnel.Node {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.node
}

// Run serves until ctx ends, then shuts everything down. Only one agent
// serves a data directory at a time.
//
// The LAN paths come up first: the embedded relay and the LAN tunnel,
// then SSH directly on the LAN and discovery. The public relay is left to
// the background, since a device on a LAN without internet access would
// otherwise wait for a timeout it cannot avoid.
func (a *Agent) Run(ctx context.Context) error {
	release, err := acquireLock(a.cfg.DataDir)
	if err != nil {
		a.Close()
		return fmt.Errorf("agent: %w", err)
	}
	defer release()

	// Stop ends the agent from within, through the control channel.
	ctx, stop := context.WithCancel(ctx)
	a.mu.Lock()
	a.stop = stop
	a.mu.Unlock()
	defer func() {
		stop()
		a.mu.Lock()
		a.stop = nil
		a.mu.Unlock()
	}()

	if err := a.startTunnel(ctx); err != nil {
		a.Close()
		return err
	}
	if a.cfg.SSHPort >= 0 {
		addr := a.cfg.SSHBind
		if addr == "" {
			addr = fmt.Sprintf(":%d", a.cfg.SSHPort)
		}
		listen, err := a.ssh.ListenAndServe(sshserver.OriginLAN, addr)
		if err != nil {
			a.Close()
			return fmt.Errorf("agent: listening for SSH: %w", err)
		}
		a.mu.Lock()
		a.addr = listen
		a.mu.Unlock()
		a.logf("agent %s: direct SSH on %s", a.name, listen)
	}
	if err := a.startControl(); err != nil {
		a.logf("agent %s: %v; `tailpaw agent pair` and friends will not work", a.name, err)
	}
	if a.cfg.DiscoverPort >= 0 && a.cfg.DiscoverMode != discover.ModeOff {
		if err := a.startDiscovery(ctx); err != nil {
			a.logf("agent %s: %v; `tailpaw add --lan` will not find this device", a.name, err)
		}
	}
	if a.cfg.Serving != nil {
		a.cfg.Serving()
	}
	<-ctx.Done()
	a.Close()
	return nil
}

// startTunnel starts the tunnel layer and serves SSH on whatever tunnels
// it opens: the LAN one at once, the public one whenever it comes up.
func (a *Agent) startTunnel(ctx context.Context) error {
	a.mu.Lock()
	node, err := tunnel.Start(ctx, tunnel.NodeOptions{
		Identity:  a.identity,
		DataDir:   a.cfg.DataDir,
		RelayAddr: a.cfg.RelayAddr, STUNAddr: a.cfg.STUNAddr,
		WAN: a.cfg.WAN, DERPMapURL: a.cfg.DERPMapURL, RegionID: a.cfg.RegionID,
		Logf: a.debugf,
	})
	if err != nil {
		a.mu.Unlock()
		return fmt.Errorf("agent: tunnel: %w", err)
	}
	a.node = node
	a.mu.Unlock()
	if ln := node.LANListener(); ln != nil {
		go a.serveTunnel(sshserver.OriginTunnelLAN, ln)
	}
	if a.cfg.WAN {
		go func() {
			ln, err := node.ListenWAN(ctx)
			if err != nil {
				return // closed, or the agent is stopping
			}
			a.logf("agent %s: serving SSH through the public relay", a.name)
			a.serveTunnel(sshserver.OriginTunnelWAN, ln)
		}()
	}
	return nil
}

// serveTunnel serves SSH on a tunnel's listener until it closes.
func (a *Agent) serveTunnel(origin sshserver.Origin, ln net.Listener) {
	if err := a.ssh.Serve(origin, ln); err != nil && !errors.Is(err, gliderssh.ErrServerClosed) {
		a.logf("agent %s: tunnel %s ended: %v", a.name, origin, err)
	}
}

// DiscoverAddr is the address discovery probes are answered on, once Run
// has started the responder.
func (a *Agent) DiscoverAddr() net.Addr {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.discover
}

// startDiscovery answers LAN probes. It listens on every interface unless
// told otherwise: probes arrive as broadcasts, which a socket bound to a
// single address does not get.
func (a *Agent) startDiscovery(ctx context.Context) error {
	mode := a.cfg.DiscoverMode
	if mode == "" {
		mode = discover.ModeOpen
	}
	opts := []discover.ResponderOption{discover.WithLogf(a.logf)}
	if a.cfg.DiscoverMulticast {
		opts = append(opts, discover.WithMulticast())
	}
	r, err := discover.NewResponder(discoveryIdentity{a}, mode, opts...)
	if err != nil {
		return err
	}
	if err := r.Listen(net.JoinHostPort(a.cfg.DiscoverBind, fmt.Sprint(a.cfg.DiscoverPort))); err != nil {
		return err
	}
	a.mu.Lock()
	a.responder, a.discover = r, r.Addr()
	a.mu.Unlock()
	go func() {
		if err := r.Serve(ctx); err != nil && !errors.Is(err, context.Canceled) {
			a.logf("agent %s: discovery ended with %v", a.name, err)
		}
	}()
	return nil
}

// stopDiscovery closes the responder.
func (a *Agent) stopDiscovery() {
	a.mu.Lock()
	r := a.responder
	a.responder, a.discover = nil, nil
	a.mu.Unlock()
	if r != nil {
		r.Close() //nolint:errcheck // stopping
	}
}

// discoveryIdentity is what the discovery responder says about this device.
type discoveryIdentity struct {
	a *Agent
}

func (d discoveryIdentity) Describe() discover.Device {
	a := d.a
	lan, tun := a.lanInfo(), a.tunnelInfo()
	return discover.Device{
		ID: a.identity.ID(), Name: a.name, OS: runtime.GOOS, Arch: runtime.GOARCH, Ver: a.version(),
		SSH: lan.SSHPort, DERP: lan.DERPPort, STUN: lan.STUNPort, DERPCert: tun.DERPCert,
		HK: a.HostKeyFingerprint(), LANMode: lan.LANMode,
	}
}

func (d discoveryIdentity) PairingOpen() bool { return d.a.clients.PairingWindowOpen() }

func (d discoveryIdentity) Enrolled(fp [32]byte) bool { return d.a.clients.Enrolled(fp) }

// Close stops everything the agent serves and waits for its tasks to end.
func (a *Agent) Close() {
	a.stopDiscovery()
	a.stopControl()
	a.mu.Lock()
	node := a.node
	a.node, a.addr = nil, nil
	a.mu.Unlock()
	if node != nil {
		node.Close() //nolint:errcheck // ends the tunnel listeners too
	}
	a.ssh.Close()   //nolint:errcheck // closing a closed server reports nothing useful
	a.tasks.Close() //nolint:errcheck
	a.audit.Close() //nolint:errcheck
}

// tailpawSubsystem serves the "tailpaw" subsystem on a session channel.
//
// What a session may call follows from how it authenticated. A pairing
// code buys the least there is: the session may learn about the device
// and enroll a key, and that is all. Every method that does anything on
// the device, running a command above all, is for a session that came
// with an enrolled key; for the others it is refused by name, so that a
// client learns why rather than that the method does not exist.
func (a *Agent) tailpawSubsystem(sess gliderssh.Session) {
	access := sshserver.SessionAccess(sess.Context())
	if access.Level == sshserver.AccessNone {
		return // the SSH server ends such sessions itself
	}
	conn := protocol.NewConn(sess, protocol.WithLogf(a.logf))
	conn.Handle(protocol.MethodPing, a.ping)
	conn.Handle(protocol.MethodDeviceInfo, func(context.Context, json.RawMessage) (any, error) {
		return a.deviceInfo(access), nil
	})
	conn.Handle(protocol.MethodDeviceEnroll, func(ctx context.Context, raw json.RawMessage) (any, error) {
		return a.deviceEnroll(ctx, access, raw)
	})
	if access.Level != sshserver.AccessFull {
		refuse := func(context.Context, json.RawMessage) (any, error) {
			return nil, protocol.NewError(protocol.CodeForbidden,
				"this session was authenticated with a pairing code and may only enroll a key; connect again with that key to do anything else")
		}
		for _, m := range inDeviceMethods {
			conn.Handle(m, refuse)
		}
		a.serveSubsystems(conn, sess)
		return
	}
	conn.Handle(protocol.MethodDevicePairOpen, func(_ context.Context, raw json.RawMessage) (any, error) {
		return a.devicePairOpen(access, raw)
	})
	// Every command is to be on record, and this is how most of them
	// arrive: as tasks through the tailpaw subsystem, not as sessions of
	// their own. The audit trail names each as it starts, under the
	// client's name; what became of it is kept with the task.
	onRecord := func(terminal bool) started {
		return func(command, task string, err error) {
			a.audit.Log(sshserver.CommandEvent(sess, command, terminal, task, err)) //nolint:errcheck // the logger keeps its first error
		}
	}
	conn.Handle(protocol.MethodTaskStart, func(ctx context.Context, raw json.RawMessage) (any, error) {
		return a.startTask(ctx, raw, onRecord(false))
	})
	conn.Handle(protocol.MethodTaskList, a.taskList)
	conn.Handle(protocol.MethodTaskGet, a.taskGet)
	conn.Handle(protocol.MethodTaskOutput, a.taskOutput)
	conn.Handle(protocol.MethodTaskWrite, a.taskWrite)
	conn.Handle(protocol.MethodTaskCloseInput, a.taskCloseInput)
	conn.Handle(protocol.MethodTaskResize, a.taskResize)
	conn.Handle(protocol.MethodTaskKill, a.taskKill)
	conn.Handle(protocol.MethodTaskRemove, a.taskRemove)
	conn.Handle(protocol.MethodPtyOpen, func(ctx context.Context, raw json.RawMessage) (any, error) {
		return a.openTerminal(ctx, raw, onRecord(true))
	})
	conn.Handle(protocol.MethodPtyRead, a.ptyRead)
	conn.Handle(protocol.MethodPtyWrite, a.taskWrite)
	conn.Handle(protocol.MethodPtyResize, a.taskResize)
	conn.Handle(protocol.MethodPtyClose, a.taskKill)
	a.serveSubsystems(conn, sess)
}

// inDeviceMethods are the methods that act on the device, and so need an
// enrolled key. Every method the subsystem answers is either one of these
// or one of ping, device.info and device.enroll.
var inDeviceMethods = []string{
	protocol.MethodDevicePairOpen,
	protocol.MethodTaskStart, protocol.MethodTaskList, protocol.MethodTaskGet, protocol.MethodTaskOutput,
	protocol.MethodTaskWrite, protocol.MethodTaskCloseInput, protocol.MethodTaskResize, protocol.MethodTaskKill,
	protocol.MethodTaskRemove,
	protocol.MethodPtyOpen, protocol.MethodPtyRead, protocol.MethodPtyWrite, protocol.MethodPtyResize, protocol.MethodPtyClose,
}

// serveSubsystems answers requests until the session ends, then reports
// the exit status.
func (a *Agent) serveSubsystems(conn *protocol.Conn, sess gliderssh.Session) {
	err := conn.Serve(sess.Context())
	switch {
	case err == nil, errors.Is(err, io.EOF), errors.Is(err, context.Canceled), errors.Is(err, protocol.ErrClosed):
		sess.Exit(0) //nolint:errcheck // a closed channel has nothing left to tell
	default:
		a.logf("agent %s: tailpaw subsystem ended with %v", a.name, err)
		sess.Exit(1) //nolint:errcheck
	}
}

func (a *Agent) ping(context.Context, json.RawMessage) (any, error) {
	return protocol.PingResult{ServerTime: time.Now(), Version: a.version(), Protocol: protocol.Version}, nil
}

// tunnelStatus is what the tunnel layer says about itself right now.
func (a *Agent) tunnelStatus() tunnel.Status {
	node := a.Tunnel()
	if node == nil {
		return tunnel.Status{ID: a.identity.ID()}
	}
	return node.Status()
}

// tunnelInfo describes the tunnels, or their absence.
func (a *Agent) tunnelInfo() protocol.TunnelInfo {
	st := a.tunnelStatus()
	return protocol.TunnelInfo{
		WANAddr: st.WANAddr, LANAddr: st.LANAddr, WANReady: st.WANReady, LANReady: st.LANReady,
		DERPCert: st.DERPCert, WANError: st.WANError,
	}
}

// deviceInfo describes the device for the client.
func (a *Agent) deviceInfo(access sshserver.Access) protocol.DeviceInfo {
	info := protocol.DeviceInfo{
		Name: a.name, ID: a.identity.ID(), HostKey: a.HostKeyFingerprint(),
		OS: runtime.GOOS, Arch: runtime.GOARCH, Version: a.version(),
		Hostname: hostname(), PairedAs: access.Client, Tunnel: a.tunnelInfo(),
		Forwarding: protocol.LoopbackForwarding(),
	}
	if u, err := user.Current(); err == nil {
		info.User = u.Username
	}
	if home, err := os.UserHomeDir(); err == nil {
		info.Home = home
	}
	info.Shells.Default = string(shellrun.Default())
	for _, sh := range shellrun.Available() {
		info.Shells.Available = append(info.Shells.Available, string(sh.Shell))
	}
	info.CodePage = codePages()
	info.LAN = a.lanInfo()
	lim := a.tasks.Limits()
	info.Limits = protocol.TaskLimits{
		MaxRunning: lim.MaxRunning, DefaultTimeoutS: lim.DefaultTimeout.Seconds(), MaxTimeoutS: lim.MaxTimeout.Seconds(),
		RingBytes: lim.RingBytes, SpillBytes: lim.SpillBytes, MaxInlineBytes: int(a.inlineMax),
	}
	return info
}

// lanInfo is how the device can be reached on its own network.
func (a *Agent) lanInfo() protocol.LANInfo {
	lan := protocol.LANInfo{IPs: lanIPs(), LANMode: protocol.LANModeOff}
	if port := a.sshPort(); port != 0 {
		lan.SSHPort = port
	}
	st := a.tunnelStatus()
	lan.DERPPort, lan.STUNPort = st.DERPPort, st.STUNPort
	switch {
	case lan.SSHPort != 0 && st.LANAddr != "":
		lan.LANMode = protocol.LANModeBoth
	case lan.SSHPort != 0:
		lan.LANMode = protocol.LANModeDirect
	case st.LANAddr != "":
		lan.LANMode = protocol.LANModeTunnel
	}
	return lan
}

// sshPort is the port of the direct SSH listener, 0 with no listener.
func (a *Agent) sshPort() int {
	addr := a.Addr()
	if addr == nil {
		return 0
	}
	_, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return 0
	}
	n, _ := atoi(port)
	return n
}

// deviceEnroll enrolls a key on behalf of a pairing-code session. The code
// got the session this far; whether the key is enrolled is the device's
// operator's say, who is shown its fingerprint.
func (a *Agent) deviceEnroll(ctx context.Context, access sshserver.Access, raw json.RawMessage) (any, error) {
	if !access.EnrollAllowed() {
		return nil, protocol.NewError(protocol.CodeForbidden, "device.enroll is only for a session authenticated with a pairing code")
	}
	var req protocol.DeviceEnrollRequest
	if err := protocol.DecodeParams(raw, &req); err != nil {
		return nil, err
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.PublicKey))
	if err != nil {
		return nil, protocol.NewError(protocol.CodeInvalidParams, "public_key is not one OpenSSH public key: %v", err)
	}
	if err := clients.ValidName(req.Name); err != nil {
		return nil, protocol.NewError(protocol.CodeInvalidParams, "name: %v", err)
	}
	ctx, cancel := context.WithTimeout(ctx, enrollConfirmTimeout)
	defer cancel()
	switch a.clients.DecideEnroll(ctx, clients.EnrollRequest{
		Name: req.Name, Fingerprint: ssh.FingerprintSHA256(pub), PublicKey: pub, Remote: access.Remote,
	}) {
	case clients.EnrollUnattended:
		return nil, protocol.NewError(protocol.CodePairingRequired,
			"nobody at the device confirmed this key; on it, run `tailpaw agent pair` and stay there to approve it, or `tailpaw agent pair --yes` to approve every key with the code")
	case clients.EnrollRefused:
		a.audit.Log(audit.Event{Type: "enroll", Outcome: "denied", Origin: access.Origin.String(), User: access.User, Key: ssh.FingerprintSHA256(pub), Detail: "refused on the device"}) //nolint:errcheck
		return nil, protocol.NewError(protocol.CodeForbidden, "the device's operator did not approve this key")
	}
	c, err := a.clients.Add(pub, req.Name, "pairing")
	if err != nil {
		return nil, protocol.NewError(protocol.CodeInternalError, "enrolling the key: %v", err)
	}
	a.audit.Log(audit.Event{Type: "enroll", Outcome: "ok", Origin: access.Origin.String(), User: access.User, Client: c.Name, Key: c.Fingerprint, Detail: "pairing code, approved on the device"}) //nolint:errcheck
	return protocol.DeviceEnrollResult{Name: c.Name, HostKey: a.HostKeyFingerprint(), Tunnel: a.tunnelInfo()}, nil
}

// devicePairOpen opens a pairing window on behalf of an enrolled client.
// The client is enrolled, so a key it vouches for with the code needs no
// further confirmation.
func (a *Agent) devicePairOpen(access sshserver.Access, raw json.RawMessage) (any, error) {
	if access.Level != sshserver.AccessFull {
		return nil, protocol.NewError(protocol.CodeForbidden, "device.pair_open requires an enrolled key")
	}
	var req protocol.PairOpenRequest
	if err := protocol.DecodeParams(raw, &req); err != nil {
		return nil, err
	}
	if req.Minutes < 1 || req.Minutes > 60 {
		return nil, protocol.NewError(protocol.CodeInvalidParams, "minutes must be between 1 and 60")
	}
	window := time.Duration(req.Minutes) * time.Minute
	_, expires := a.clients.OpenPairing(window, min(5*time.Minute, window))
	a.clients.SetApprover(clients.ApproveAll{})
	a.audit.Log(audit.Event{Type: "pairing", Outcome: "ok", Origin: access.Origin.String(), User: access.User, Client: access.Client, Detail: fmt.Sprintf("window open for %d minutes", req.Minutes)}) //nolint:errcheck
	return protocol.PairOpenResult{ExpiresAt: expires}, nil
}

// atoi parses a port number.
func atoi(s string) (int, bool) {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
		if n > 65535 {
			return 0, false
		}
	}
	return n, len(s) > 0 && n > 0
}

// hostname is the machine's own name.
func hostname() string {
	h, _ := os.Hostname()
	return h
}

// lanIPs lists this machine's IPv4 addresses that another machine could
// reach it at, in a stable order: not loopback, and not link-local. A
// link-local address (169.254.0.0/16) is what an adapter with no network
// assigns itself; a machine with many virtual adapters has many, and a
// client that tried them would spend its whole budget on timeouts.
func lanIPs() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.IsLoopback() || ipn.IP.IsLinkLocalUnicast() || ipn.IP.To4() == nil {
			continue
		}
		out = append(out, ipn.IP.String())
	}
	sort.Strings(out)
	return out
}

// ClientCount is how many clients are enrolled.
func (a *Agent) ClientCount() int { return a.clients.Count() }
