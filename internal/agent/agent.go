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
	"tailpaw/internal/protocol"
	"tailpaw/internal/shellrun"
	"tailpaw/internal/sshserver"
	"tailpaw/internal/tasks"
)

// Defaults for Config fields left at zero.
const (
	DefaultInlineBytes = 64 << 10  // per stream in an inline result
	MaxInlineBytes     = 384 << 10 // keeps a result under the protocol's frame limit, base64 included
)

// Config configures an Agent.
type Config struct {
	// DataDir holds the identity, the enrolled clients, the audit log and
	// the tasks' output. It is created when needed.
	DataDir string
	// Name is what the device is called. Empty means the host name.
	Name    string
	Version string
	// SSHPort is the TCP port of the direct SSH listener on the LAN. Zero
	// lets the system pick one; below zero turns the listener off.
	SSHPort int
	// DefaultShell runs the commands of ordinary SSH sessions. Empty means
	// shellrun.Default.
	DefaultShell string
	// HandshakeTimeout bounds the SSH handshake. Zero means 15 seconds.
	HandshakeTimeout time.Duration
	// Limits bound the tasks. Zero fields take tasks' defaults.
	Limits tasks.Limits
	// MaxInlineBytes caps what each stream contributes to an inline result.
	// Zero means DefaultInlineBytes.
	MaxInlineBytes int
	// Tunnel reports the device's tailcat tunnels, if it serves any.
	Tunnel TunnelStatus
	// Logf receives diagnostics. Nil discards them.
	Logf func(format string, args ...any)
}

// TunnelStatus is what the tunnel layer reports about itself: for device
// info, for pairing strings, and for the LAN addresses a client needs.
type TunnelStatus interface {
	// Info describes the tunnels as they are right now.
	Info() protocol.TunnelInfo
	// ID is the device's node public key as text, "nodekey:<hex>", or
	// empty when the device has no tunnel identity.
	ID() string
	// LAN describes the embedded relay and says "tunnel" as its LAN mode
	// when the device can be reached through it on the LAN.
	LAN() protocol.LANInfo
}

// Agent is the device side of Tailpaw.
type Agent struct {
	cfg       Config
	logf      func(format string, args ...any)
	name      string
	hostKey   ssh.Signer
	audit     *audit.Logger
	clients   *clients.Store
	tasks     *tasks.Registry
	ssh       *sshserver.Server
	inlineMax int64

	mu   sync.Mutex
	addr net.Addr
	ctrl *control
}

// New prepares an agent. It listens nowhere until Run.
func New(cfg Config) (*Agent, error) {
	if cfg.DataDir == "" {
		return nil, errors.New("agent: DataDir is required")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("agent: data directory: %w", err)
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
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
	inlineMax := int64(cfg.MaxInlineBytes)
	if inlineMax <= 0 {
		inlineMax = DefaultInlineBytes
	}
	inlineMax = min(inlineMax, MaxInlineBytes)

	a := &Agent{
		cfg: cfg, logf: logf, name: name, hostKey: hostKey,
		audit: auditLog, clients: store, tasks: registry, inlineMax: inlineMax,
	}
	sshServer, err := sshserver.New(sshserver.Options{
		HostKey:          hostKey,
		Clients:          store,
		Audit:            auditLog,
		Version:          "Tailpaw_" + a.version(),
		DefaultShell:     shellrun.Shell(cfg.DefaultShell),
		Tailpaw:          a.tailpawSubsystem,
		HandshakeTimeout: cfg.HandshakeTimeout,
		Logf:             logf,
	})
	if err != nil {
		return nil, err
	}
	a.ssh = sshServer
	return a, nil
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

// Run serves until ctx ends, then shuts everything down.
func (a *Agent) Run(ctx context.Context) error {
	if a.cfg.SSHPort >= 0 {
		addr, err := a.ssh.ListenAndServe(sshserver.OriginLAN, fmt.Sprintf(":%d", a.cfg.SSHPort))
		if err != nil {
			a.Close()
			return fmt.Errorf("agent: listening for SSH: %w", err)
		}
		a.mu.Lock()
		a.addr = addr
		a.mu.Unlock()
		a.logf("agent %s: direct SSH on %s", a.name, addr)
	}
	if err := a.startControl(); err != nil {
		a.logf("agent %s: %v; `tailpaw agent pair` and friends will not work", a.name, err)
	}
	<-ctx.Done()
	a.Close()
	return nil
}

// Close stops everything the agent serves and waits for its tasks to end.
func (a *Agent) Close() {
	a.stopControl()
	a.ssh.Close()   //nolint:errcheck // closing a closed server reports nothing useful
	a.tasks.Close() //nolint:errcheck
	a.audit.Close() //nolint:errcheck
}

// tailpawSubsystem serves the "tailpaw" subsystem on a session channel.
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
	conn.Handle(protocol.MethodDeviceEnroll, func(_ context.Context, raw json.RawMessage) (any, error) {
		return a.deviceEnroll(access, raw)
	})
	conn.Handle(protocol.MethodDevicePairOpen, func(_ context.Context, raw json.RawMessage) (any, error) {
		return a.devicePairOpen(access, raw)
	})
	conn.Handle(protocol.MethodTaskStart, a.taskStart)
	conn.Handle(protocol.MethodTaskList, a.taskList)
	conn.Handle(protocol.MethodTaskGet, a.taskGet)
	conn.Handle(protocol.MethodTaskOutput, a.taskOutput)
	conn.Handle(protocol.MethodTaskWrite, a.taskWrite)
	conn.Handle(protocol.MethodTaskResize, a.taskResize)
	conn.Handle(protocol.MethodTaskKill, a.taskKill)
	conn.Handle(protocol.MethodTaskRemove, a.taskRemove)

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

// tunnelInfo describes the tunnels, or their absence.
func (a *Agent) tunnelInfo() protocol.TunnelInfo {
	if a.cfg.Tunnel == nil {
		return protocol.TunnelInfo{}
	}
	return a.cfg.Tunnel.Info()
}

// deviceInfo describes the device for the client.
func (a *Agent) deviceInfo(access sshserver.Access) protocol.DeviceInfo {
	info := protocol.DeviceInfo{
		Name: a.name, HostKey: a.HostKeyFingerprint(),
		OS: runtime.GOOS, Arch: runtime.GOARCH, Version: a.version(),
		Hostname: hostname(), PairedAs: access.Client, Tunnel: a.tunnelInfo(),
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
	direct := a.cfg.SSHPort >= 0
	if direct {
		if addr := a.Addr(); addr != nil {
			if _, port, err := net.SplitHostPort(addr.String()); err == nil {
				lan.SSHPort, _ = atoi(port)
			}
		}
	}
	tunnel := false
	if a.cfg.Tunnel != nil {
		t := a.cfg.Tunnel.LAN()
		lan.DERPPort, lan.STUNPort = t.DERPPort, t.STUNPort
		tunnel = t.LANMode == protocol.LANModeBoth || t.LANMode == protocol.LANModeTunnel
	}
	switch {
	case direct && tunnel:
		lan.LANMode = protocol.LANModeBoth
	case direct:
		lan.LANMode = protocol.LANModeDirect
	case tunnel:
		lan.LANMode = protocol.LANModeTunnel
	}
	return lan
}

// deviceEnroll enrolls a key on behalf of a pairing-code session.
func (a *Agent) deviceEnroll(access sshserver.Access, raw json.RawMessage) (any, error) {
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
	c, err := a.clients.Add(pub, req.Name, "pairing")
	if err != nil {
		return nil, protocol.NewError(protocol.CodeInternalError, "enrolling the key: %v", err)
	}
	a.audit.Log(audit.Event{Type: "enroll", Outcome: "ok", Origin: access.Origin.String(), User: access.User, Client: c.Name, Key: c.Fingerprint, Detail: "pairing code"}) //nolint:errcheck
	return protocol.DeviceEnrollResult{HostKey: a.HostKeyFingerprint(), Tunnel: a.tunnelInfo()}, nil
}

// devicePairOpen opens a pairing window on behalf of an enrolled client.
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

// lanIPs lists this machine's IPv4 addresses that are not loopback, in a
// stable order.
func lanIPs() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.IsLoopback() || ipn.IP.To4() == nil {
			continue
		}
		out = append(out, ipn.IP.String())
	}
	sort.Strings(out)
	return out
}

// ClientCount is how many clients are enrolled.
func (a *Agent) ClientCount() int { return a.clients.Count() }
