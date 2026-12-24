// Package client is the local side of Tailpaw: it reaches paired devices
// over SSH, verifies them against what was paired, and exposes what the
// tailpaw subsystem and SFTP offer as plain Go calls for the CLI and the
// MCP server.
//
// A device is reached by whichever of three routes answers first: SSH
// directly over the LAN, or a tailcat tunnel through the device's
// embedded relay or through the public one. See Connect for how they are
// raced; nothing else in the package knows which one carried a session,
// except Session.Path.
//
// Every call that can fail returns an *Error with a stable code, so that an
// agent can act on the code rather than on message text.
package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"tailpaw/internal/discover"
	"tailpaw/internal/pairing"
	"tailpaw/internal/protocol"
	"tailpaw/internal/registry"
	"tailpaw/internal/sshserver"
	"tailpaw/internal/tunnel"
)

// Error codes. They are part of the contract with agents.
const (
	ErrDeviceNotFound  = "device_not_found"
	ErrUnreachable     = "unreachable"
	ErrHostKeyMismatch = "host_key_mismatch"
	ErrAuthFailed      = "auth_failed"
	ErrPairingRequired = "pairing_required"
	ErrTimeout         = "timeout"
	ErrRemote          = "remote_error"
	ErrTooManyTasks    = "too_many_tasks"
	ErrRateLimited     = "rate_limited"
	ErrUnsupported     = "unsupported"
	ErrInvalid         = "invalid_request"
	ErrFile            = "file_error"
	ErrCanceled        = "canceled"
)

// Error is what every failing call returns.
type Error struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Detail    any    `json:"detail,omitempty"`
	Hint      string `json:"hint,omitempty"`
	Retryable bool   `json:"retryable"`
	Cause     error  `json:"-"`
}

func (e *Error) Error() string {
	if e.Hint != "" {
		return e.Message + " (" + e.Hint + ")"
	}
	return e.Message
}

func (e *Error) Unwrap() error { return e.Cause }

// ErrClosed is what a terminal's methods return once its session has
// ended. AsError turns it into an error with the code ErrRemote.
var ErrClosed = errors.New("client: the terminal session has ended")

// fail builds an Error.
func fail(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// failWith builds an Error around a cause.
func failWith(cause error, code, format string, args ...any) *Error {
	e := fail(code, format, args...)
	e.Cause = cause
	return e
}

// AsError turns any error into an *Error, classifying what it can.
func AsError(err error) *Error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	var rpcErr *protocol.Error
	if errors.As(err, &rpcErr) {
		return remoteError(rpcErr)
	}
	switch {
	case errors.Is(err, context.Canceled):
		return failWith(err, ErrCanceled, "the operation was canceled")
	case errors.Is(err, context.DeadlineExceeded):
		e := failWith(err, ErrTimeout, "the operation did not finish in time")
		e.Retryable = true
		return e
	case errors.Is(err, protocol.ErrClosed):
		// The session ended under the call: the connection broke, or was
		// closed. Nothing is known about the device, so it is worth another
		// connection.
		e := failWith(err, ErrUnreachable, "the connection to the device ended")
		e.Retryable = true
		return e
	}
	return failWith(err, ErrRemote, "%v", err)
}

// remoteError maps a protocol error to the client's codes.
func remoteError(rpcErr *protocol.Error) *Error {
	e := &Error{Code: ErrRemote, Message: rpcErr.Message, Cause: rpcErr}
	if rpcErr.Data != nil {
		e.Detail = map[string]any{"rpc_code": rpcErr.Code, "data": rpcErr.Data}
	}
	switch rpcErr.Code {
	case protocol.CodeTooManyTasks:
		e.Code, e.Retryable = ErrTooManyTasks, true
		e.Message = "the device is running as many tasks as it allows: " + rpcErr.Message
		e.Hint = "wait for a task to finish, or end one"
	case protocol.CodeSpawnError:
		e.Message = "the device could not start the command: " + rpcErr.Message
	case protocol.CodeForbidden, protocol.CodePairingRequired:
		e.Message = "the device refused the request: " + rpcErr.Message
	case protocol.CodeUnsupported:
		e.Code = ErrUnsupported
	case protocol.CodeInternalError:
		e.Retryable = true
	}
	return e
}

// Config configures a Client.
type Config struct {
	// DataDir holds devices.json and, unless KeyPath is set, the local
	// SSH key. It is created when needed.
	DataDir string
	// KeyPath is the local tool's SSH private key. Empty means
	// DataDir/id_ed25519.
	KeyPath string
	// DiscoverPort is the UDP port agents answer probes on. Zero means
	// discover.DefaultPort.
	DiscoverPort int
	// DiscoverTimeout bounds a LAN discovery. Zero means 1.5 seconds.
	DiscoverTimeout time.Duration
	// DiscoverMulticast also sends probes to discover.MulticastGroup. Off
	// by default: Wi-Fi networks drop multicast more often than they pass
	// it, and only an agent started with --multicast answers it. It is
	// for a network where broadcast does not get through.
	DiscoverMulticast bool
	// DiscoverInterfaces lists the network interfaces a discovery probes
	// from; nil means all of them. A test names the loopback alone
	// (discover.LoopbackOnly): probing from a real interface broadcasts on
	// that network, and on Windows brings up the firewall's prompt.
	DiscoverInterfaces func() ([]net.Interface, error)
	// Probe replaces the LAN discovery, for tests that must stay off the
	// network. Nil uses discover.Prober.
	Probe func(ctx context.Context, keyFP [32]byte, hints []string) ([]discover.Result, error)
	// Logf receives diagnostics: the routes tried to reach a device and
	// what each came to, and what the LAN discovery did. Nil discards them.
	Logf func(format string, args ...any)
	// Debugf receives the tunnel's own diagnostics, which are many. Nil
	// discards them.
	Debugf func(format string, args ...any)
}

// Client reaches paired devices.
type Client struct {
	cfg    Config
	reg    *registry.Registry
	key    ssh.Signer
	logf   func(format string, args ...any)
	debugf func(format string, args ...any)

	nameOnce sync.Once
	name     string
}

// DefaultDir returns where the local tool keeps its data.
func DefaultDir() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "tailpaw")
}

// Open loads the device registry and the local key.
func Open(cfg Config) (*Client, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = DefaultDir()
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("client: data directory: %w", err)
	}
	keyPath := cfg.KeyPath
	if keyPath == "" {
		keyPath = filepath.Join(cfg.DataDir, "id_ed25519")
	}
	key, err := registry.LoadOrGenerateKey(keyPath)
	if err != nil {
		return nil, fmt.Errorf("client: local key: %w", err)
	}
	reg, err := registry.Open(filepath.Join(cfg.DataDir, "devices.json"))
	if err != nil {
		return nil, err
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	debugf := cfg.Debugf
	if debugf == nil {
		debugf = func(string, ...any) {}
	}
	return &Client{cfg: cfg, reg: reg, key: key, logf: logf, debugf: debugf}, nil
}

// PublicKey is the local tool's SSH public key, in authorized_keys form.
func (c *Client) PublicKey() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c.key.PublicKey())))
}

// Fingerprint is the local public key's SHA-256 fingerprint, in the form
// ssh-keygen prints. A device shows it when this tool asks to pair, for
// its operator to compare with what this tool prints.
func (c *Client) Fingerprint() string {
	return ssh.FingerprintSHA256(c.key.PublicKey())
}

// Name is what a device calls this tool when it enrolls the key without
// being told a name: this computer's name, made fit for one.
func (c *Client) Name() string { return c.localName() }

// StoreDevice adds a device to the registry, or replaces what is known
// about one of that name. It does not contact the device. AddDevice is
// this for a pairing string; a caller that learned a device's details in
// another way, such as where it is on the LAN, uses this.
func (c *Client) StoreDevice(d registry.Device) error {
	if err := c.reg.Put(d); err != nil {
		return failWith(err, ErrInvalid, "saving the device: %v", err)
	}
	return nil
}

// localName is what the device calls this tool when it enrolls the key
// without being told a name: this computer's name, made fit for one.
func (c *Client) localName() string {
	c.nameOnce.Do(func() {
		host, _ := os.Hostname()
		host = strings.Split(host, ".")[0]
		host = strings.Trim(localNameRe.ReplaceAllString(host, "-"), "-._")
		if len(host) > 63 {
			host = host[:63]
		}
		if host == "" {
			host = "client"
		}
		c.name = host
	})
	return c.name
}

// localNameRe matches what may not be in a name (see clients.ValidName).
var localNameRe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// Devices lists the paired devices.
func (c *Client) Devices() []registry.Device { return c.reg.List() }

// Device returns one paired device. An unknown name is an error whose
// hint says which names there are, since a name is easy to get wrong.
func (c *Client) Device(name string) (registry.Device, error) {
	d, ok := c.reg.Get(name)
	if !ok {
		e := fail(ErrDeviceNotFound, "no device named %q", name)
		if paired := c.reg.List(); len(paired) == 0 {
			e.Hint = "no device is paired yet; run `tailpaw add`"
		} else {
			names := make([]string, 0, len(paired))
			for _, p := range paired {
				names = append(names, p.Name)
			}
			e.Hint = "paired devices: " + strings.Join(names, ", ")
		}
		return d, e
	}
	return d, nil
}

// RemoveDevice forgets a paired device.
func (c *Client) RemoveDevice(name string) error {
	ok, err := c.reg.Remove(name)
	if err != nil {
		return failWith(err, ErrRemote, "forgetting %q: %v", name, err)
	}
	if !ok {
		return fail(ErrDeviceNotFound, "no device named %q", name)
	}
	return nil
}

// AddDevice stores the device a pairing string describes. It does not
// contact the device: the string was printed by the device itself, and
// carries its host key and its tunnel address.
func (c *Client) AddDevice(s string) (registry.Device, error) {
	info, err := pairing.Parse(s)
	if err != nil {
		return registry.Device{}, failWith(err, ErrInvalid, "not a pairing string: %v", err)
	}
	d := registry.FromPairing(info, time.Now())
	if err := c.reg.Put(d); err != nil {
		return d, failWith(err, ErrInvalid, "saving the device: %v", err)
	}
	return d, nil
}

// The race's budgets and delays. A route that has not finished within its
// budget has lost, whether or not the device would have answered later.
const (
	// directBudget covers a TCP connection and an SSH handshake on the
	// LAN, which take a few milliseconds.
	directBudget = 2 * time.Second
	// A tunnel has to start a network stack, register with a relay and
	// complete a WireGuard handshake. Eight seconds leave room for the
	// relay round trips of a LAN; fifteen for the public relay's. Neither
	// may go below six: a handshake packet lost under load is only
	// retransmitted after five seconds, and a shorter budget would turn
	// that loss into a failure.
	tunnelLANBudget = 8 * time.Second
	tunnelWANBudget = 15 * time.Second
	// When the device may be on this LAN, the tunnels are held back, to
	// spare the relays traffic that a direct connection makes unnecessary.
	delayTunnelLAN = 100 * time.Millisecond
	delayTunnelWAN = 300 * time.Millisecond
	// staleAfter is how long the registry's knowledge of where a device
	// is on the LAN is trusted without asking again.
	staleAfter = 10 * time.Minute
	// maxTunnelCandidates bounds the LAN addresses a tunnel is tried
	// through at once: each is a network stack of its own.
	maxTunnelCandidates = 3
	// handshakeBudget bounds the SSH handshake on an open connection.
	handshakeBudget = 10 * time.Second
)

// ConnectOptions tune how a device is reached.
type ConnectOptions struct {
	// Paths restricts the race to these routes. Empty means all of them.
	Paths []registry.Path
	// Offline leaves out the public relay. On a LAN with no internet
	// access that route cannot work, and its budget would be the only
	// thing a failure has to wait for.
	Offline bool
	// NoDiscover keeps Connect from probing the LAN for the device's
	// address, and makes it rely on what the registry knows. A
	// long-lived process whose caller decides when to discover wants this.
	NoDiscover bool
}

func (o ConnectOptions) allows(p registry.Path) bool {
	if o.Offline && p == registry.PathTunnelWAN {
		return false
	}
	return len(o.Paths) == 0 || slices.Contains(o.Paths, p)
}

// Connect reaches a paired device and verifies it against what was
// paired. It races three routes and returns the first session that
// completed the SSH handshake, proved to be the device by its host key,
// authenticated with the local key and answered a ping:
//
//   - SSH directly to the device's LAN addresses;
//   - a tunnel through the device's embedded relay, at those addresses;
//   - a tunnel through the public relay, from anywhere.
//
// What the registry remembers only decides where to look first and which
// LAN addresses to try; no route is skipped on its say-so. When the
// registry's knowledge of the LAN is stale, the LAN is probed for the
// device while the first race runs; and if no route gets through, the
// device is raced again at the addresses the probe found.
func (c *Client) Connect(ctx context.Context, name string, opt ConnectOptions) (*Session, error) {
	d, err := c.Device(name)
	if err != nil {
		return nil, err
	}
	if err := validateDevice(d); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, AsError(err)
	}
	onLAN := opt.allows(registry.PathLANDirect) || opt.allows(registry.PathTunnelLAN)
	mayProbe := onLAN && !opt.NoDiscover

	// A stale registry is probed while the first race runs, so that a
	// device where the registry remembers it costs no probe at all.
	var probe *pendingProbe
	if mayProbe && time.Since(d.LastOK) > staleAfter {
		probe = c.startProbe(ctx, d)
	}
	s, attempts, last := c.race(ctx, d, c.plan(d, opt))
	if s == nil && ctx.Err() != nil {
		return nil, AsError(ctx.Err()) // the caller gave up; the device is not to blame
	}
	if s == nil && mayProbe && !answered(last) {
		// Silence is the only reason to look for the device elsewhere: a
		// device that answered, with a refusal, has said all it will.
		if probe == nil {
			probe = c.startProbe(ctx, d)
		}
		if results, err := probe.wait(ctx); err == nil {
			c.hear(d, results)
		}
		if d, err = c.Device(name); err != nil {
			return nil, err
		}
		var again []Attempt
		if s, again, last = c.race(ctx, d, c.plan(d, opt)); s == nil {
			attempts = append(attempts, again...)
		}
		if s == nil && ctx.Err() != nil {
			return nil, AsError(ctx.Err())
		}
	}
	if s == nil {
		return nil, c.unreachable(d, attempts, last)
	}
	return s, nil
}

// validateDevice reports a registry entry that no route could ever take.
func validateDevice(d registry.Device) error {
	switch {
	case d.SSHPort < 0 || d.SSHPort > 65535:
		return fail(ErrInvalid, "device %q has no valid SSH port; pair it again", d.Name)
	case d.SSHPort == 0 && d.BaseAddr() == "":
		// A device that serves neither SSH on the LAN nor any relay.
		return fail(ErrInvalid, "device %q serves neither SSH on its LAN nor a relay; pair it again", d.Name)
	}
	return nil
}

// route is one way of reaching a device.
type route struct {
	path registry.Path
	// addr is "host:port" for SSH directly over the LAN, and a tailcat
	// address for a tunnel: a credential, never to be printed whole.
	addr string
	// lanIP is the device's LAN address this route goes through, "" for
	// the public relay.
	lanIP string
	// relay is "ip:port" of the device's embedded relay, for the route
	// through it: it is looked at before a tunnel is built. "" otherwise.
	relay string
}

// plan lists the routes to a device.
func (c *Client) plan(d registry.Device, opt ConnectOptions) []route {
	var routes []route
	if opt.allows(registry.PathLANDirect) {
		for _, ip := range d.LANIPs {
			if _, err := netip.ParseAddr(ip); err == nil {
				routes = append(routes, route{path: registry.PathLANDirect, addr: net.JoinHostPort(ip, fmt.Sprint(d.SSHPort)), lanIP: ip})
			}
		}
	}
	// A tunnel through the embedded relay needs the device's identity and
	// what its relay is: an address to carry the keys, the relay's ports
	// and the pin of its certificate.
	if opt.allows(registry.PathTunnelLAN) && d.BaseAddr() != "" {
		candidates := 0
		for _, ip := range d.LANIPs {
			if candidates >= maxTunnelCandidates {
				break
			}
			relay, err := netip.ParseAddr(ip)
			if err != nil {
				continue
			}
			if addr, err := tunnel.RelayAddr(d.BaseAddr(), relay, d.DERPPort, d.STUNPort, d.DERPCert); err == nil {
				routes = append(routes, route{
					path: registry.PathTunnelLAN, addr: addr, lanIP: ip,
					relay: net.JoinHostPort(ip, fmt.Sprint(d.DERPPort)),
				})
				candidates++
			}
		}
	}
	if d.WANAddr != "" && opt.allows(registry.PathTunnelWAN) {
		routes = append(routes, route{path: registry.PathTunnelWAN, addr: d.WANAddr})
	}
	return routes
}

// Attempt is one route that was tried and did not get through.
type Attempt struct {
	Path    string `json:"path"`
	Address string `json:"address"`
	Code    string `json:"code"`
	Error   string `json:"error"`
}

// race runs every route at once and returns the session of the first that
// gets through, ending the others. When none does it returns what every
// route came to, and the most telling of their errors.
func (c *Client) race(ctx context.Context, d registry.Device, routes []route) (*Session, []Attempt, error) {
	if len(routes) == 0 {
		return nil, nil, nil
	}
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel() // ends whichever routes are still running

	type outcome = raceOutcome
	outcomes := make(chan outcome, len(routes)) // a route never waits to report
	hasDirect := slices.ContainsFunc(routes, func(r route) bool { return r.path == registry.PathLANDirect })
	for _, rt := range routes {
		go func(rt route) {
			if dl := delay(rt.path, hasDirect, d.LastPath); dl > 0 {
				select {
				case <-time.After(dl):
				case <-raceCtx.Done():
				}
			}
			bctx, bcancel := context.WithTimeout(raceCtx, budget(rt.path))
			defer bcancel()
			s, err := c.connectOne(bctx, d, rt)
			where := ""
			if err != nil && rt.display() != "" { // a tunnel's address is a credential
				where = " to " + rt.display()
			}
			outcomes <- outcome{route: rt, s: s, err: err, where: where}
		}(rt)
	}

	var attempts []Attempt
	var best error
	for failed := 1; failed <= len(routes); failed++ {
		o := <-outcomes
		if o.s == nil {
			attempts = append(attempts, Attempt{Path: string(o.path), Address: o.display(), Code: AsError(o.err).Code, Error: o.err.Error()})
			c.logf("client: %s: %s%s did not get through: %v", d.Name, o.path, o.where, o.err)
			if best == nil || moreTelling(o.err, best) {
				best = o.err
			}
			if AsError(o.err).Code == ErrAuthFailed && failed < len(routes) {
				// The device itself said no. It can only have said so once
				// it proved its host key, so it is the device, and no
				// other route to it will answer any differently. There is
				// no point in letting the tunnels run out their budgets,
				// which is seconds an agent would wait for each call: they
				// are ended here, which is also what makes them report.
				cancel()
				drainOutcomes(outcomes, len(routes)-failed)
				return nil, attempts, best
			}
			continue
		}
		if failed < len(routes) {
			// The rest end on their own once raceCtx does. A second
			// session that was already on its way is closed, not left open.
			go drainOutcomes(outcomes, len(routes)-failed)
		}
		c.reached(d, o.route, o.s)
		return o.s, attempts, nil
	}
	if failed := len(attempts); failed == len(routes) && ctx.Err() != nil {
		// The caller gave up, which is not the device's doing.
		return nil, attempts, AsError(ctx.Err())
	}
	return nil, attempts, best
}

// reached records the route a device was reached over. It is for the one
// whose session the caller gets: another may get through while the race is
// being decided, and is not the route that worked.
func (c *Client) reached(d registry.Device, rt route, s *Session) {
	_ = c.reg.Touch(d.Name, registry.Update{Path: rt.path, RTT: s.rtt, LANIP: rt.lanIP}) //nolint:errcheck // the registry is a cache
}

// drainOutcomes takes the outcomes of the routes that are still running,
// which end once the race does, and closes any session that was already
// on its way.
func drainOutcomes(outcomes <-chan raceOutcome, remaining int) {
	for ; remaining > 0; remaining-- {
		if o := <-outcomes; o.s != nil {
			o.s.Close()
		}
	}
}

// raceOutcome is how one route came out.
type raceOutcome struct {
	route
	s   *Session
	err error
	// where names the route's address for a message, "" when there is none
	// to give: a tunnel's is a credential.
	where string
}

// delay is how long a route waits before it is started: none for SSH over
// the LAN, a little for a tunnel when the device may be on this LAN, and
// none at all for the route that worked last time.
func delay(p registry.Path, hasDirect bool, last registry.Path) time.Duration {
	base := func(p registry.Path) time.Duration {
		if !hasDirect {
			return 0
		}
		switch p {
		case registry.PathTunnelLAN:
			return delayTunnelLAN
		case registry.PathTunnelWAN:
			return delayTunnelWAN
		}
		return 0
	}
	return max(base(p)-base(last), 0)
}

// budget is how long a route has.
func budget(p registry.Path) time.Duration {
	switch p {
	case registry.PathTunnelLAN:
		return tunnelLANBudget
	case registry.PathTunnelWAN:
		return tunnelWANBudget
	}
	return directBudget
}

// display is the route's address as an error may show it: a LAN address
// as it is. A tunnel address is not shown at all, not even its beginning:
// it holds the device's pre-shared key, and the route's name says as much
// about it as a reader needs.
func (r route) display() string {
	if r.path == registry.PathLANDirect {
		return r.addr
	}
	return ""
}

// answered reports whether err is a device answering rather than staying
// silent: its refusal, or a protocol it does not speak. No error at all is
// no answer either: it is what a race with no route to run comes to, as
// for a device the registry has no address for yet.
func answered(err error) bool {
	if err == nil {
		return false
	}
	switch AsError(err).Code {
	case ErrHostKeyMismatch, ErrAuthFailed, ErrUnsupported, ErrRemote, ErrInvalid:
		return true
	}
	return false
}

// moreTelling says whether err explains more than best does.
func moreTelling(err, best error) bool { return telling(err) > telling(best) }

// telling ranks an error by how much it says about why a device was not
// reached: that it answered is more than that it was silent.
func telling(err error) int {
	switch AsError(err).Code {
	case ErrHostKeyMismatch:
		return 5
	case ErrAuthFailed:
		return 4
	case ErrUnsupported:
		return 3
	case ErrTimeout:
		return 2
	case ErrUnreachable:
		return 1
	}
	return 0
}

// connectOne opens one route: a connection, the SSH handshake, the tailpaw
// subsystem and a ping. A session that comes back has proved all of that.
// The caller that keeps it calls reached.
func (c *Client) connectOne(ctx context.Context, d registry.Device, rt route) (*Session, error) {
	started := time.Now()
	if rt.relay != "" {
		// Before a network stack is built for it: a tunnel client that
		// finds the relay gone retries for as long as it has budget.
		if err := relayThere(ctx, rt.relay); err != nil {
			return nil, err
		}
	}
	var conn net.Conn
	var tc *tunnel.Client
	var err error
	if rt.path == registry.PathLANDirect {
		var dialer net.Dialer
		conn, err = dialer.DialContext(ctx, "tcp", rt.addr)
	} else if tc, err = tunnel.NewClient(rt.addr, tunnel.ClientOptions{Logf: c.debugf}); err == nil {
		conn, err = tc.Dial(ctx, tunnel.SSHPort)
	}
	if err != nil {
		abandon(tc) // nothing is left to send on a route that opened nothing
		return nil, routeFailure(ctx, rt, err)
	}
	// From here on the route's budget ends the connection, whatever is
	// waiting on it.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	s, err := c.handshake(ctx, conn, d, rt)
	if err != nil {
		conn.Close()
		abandon(tc)
		return nil, err
	}
	s.tunnel, s.rtt = tc, time.Since(started)
	c.logf("client: %s reached over %s in %v", d.Name, rt.path, s.rtt.Round(time.Millisecond))
	// What the device says about itself keeps the registry current: where
	// it is on its LAN, what relay it embeds, and its public address once
	// it has one. A device that cannot say is still reached.
	infoCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_, _ = s.Info(infoCtx) //nolint:errcheck // healing the registry is best effort
	return s, nil
}

// relayLook bounds the look at the device's LAN relay before a tunnel is
// built through it.
const relayLook = 1500 * time.Millisecond

// relayThere looks whether the device's embedded relay takes a connection
// at all. It does not when the device is off, and a tunnel client that
// finds no relay retries until its budget is over: seconds that an agent
// would wait for every call to a device that is simply not there. One
// look at the relay's port says the same in no time. The connection is
// closed at once: the tunnel makes its own.
func relayThere(ctx context.Context, relay string) error {
	ctx, cancel := context.WithTimeout(ctx, relayLook)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", relay)
	if err != nil {
		e := failWith(err, ErrUnreachable, "the device's LAN relay takes no connection at %s", relay)
		e.Retryable = true
		return e
	}
	conn.Close() //nolint:errcheck // it was only looked at
	return nil
}

// routeFailure names why a route could not even be opened.
func routeFailure(ctx context.Context, rt route, err error) error {
	var e *Error
	switch {
	case errors.Is(err, context.Canceled):
		e = failWith(err, ErrCanceled, "the attempt over %s was canceled", rt.path)
	case errors.Is(err, context.DeadlineExceeded):
		e = failWith(err, ErrTimeout, "no answer over %s within %v", rt.path, budget(rt.path))
	default:
		e = failWith(err, ErrUnreachable, "connecting over %s: %v", rt.path, err)
		e.Retryable = true
	}
	return e
}

// abandon closes a tunnel at once, dropping what it still had to send. A
// route that did not get through has nothing worth sending.
func abandon(tc *tunnel.Client) {
	if tc != nil {
		tc.Abandon()
	}
}

// handshake is what turns a connection into a session: the SSH handshake,
// which checks the device's host key; authentication with the local key;
// the tailpaw subsystem; and a ping, which proves the device speaks the
// protocol.
func (c *Client) handshake(ctx context.Context, conn net.Conn, d registry.Device, rt route) (*Session, error) {
	cc := &ssh.ClientConfig{
		User:            c.localName(),
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(c.key)},
		HostKeyCallback: pinnedHostKey(d.HostKey),
		Timeout:         handshakeBudget,
	}
	clientConn, chans, reqs, err := ssh.NewClientConn(conn, string(rt.path), cc)
	if err != nil {
		return nil, classifyHandshake(err, d, rt)
	}
	sclient := ssh.NewClient(clientConn, chans, reqs)
	refuse := func(cause error, code, format string, args ...any) (*Session, error) {
		sclient.Close() //nolint:errcheck // done with it
		return nil, failWith(cause, code, format, args...)
	}
	sess, err := sclient.NewSession()
	if err != nil {
		return refuse(err, ErrRemote, "opening a session on %s: %v", d.Name, err)
	}
	if err := sess.RequestSubsystem(sshserver.TailpawSubsystem); err != nil {
		return refuse(err, ErrUnsupported, "%s does not offer the tailpaw subsystem: %v", d.Name, err)
	}
	channel, err := protocol.SessionConn(sess)
	if err != nil {
		return refuse(err, ErrRemote, "the tailpaw subsystem: %v", err)
	}
	// A session the device refuses ends at once with the reason on its
	// stderr. It is read from here on, so that a ping left without an
	// answer can say why rather than that the device went silent.
	refusal := make(chan string, 1)
	go func() {
		stderr, err := sess.StderrPipe()
		if err != nil {
			close(refusal)
			return
		}
		text, _ := io.ReadAll(stderr)
		if msg := strings.TrimSpace(string(text)); msg != "" {
			refusal <- msg
		}
		close(refusal)
	}()
	s := &Session{
		client: c, device: d, ssh: sclient,
		rpc:  protocol.NewConn(channel, protocol.WithLogf(c.logf)),
		path: rt.path, addr: rt.addr, done: make(chan struct{}),
	}
	go func() {
		sclient.Wait() // returns once the connection has ended
		s.end()
	}()
	var pong protocol.PingResult
	if err := s.rpc.Call(ctx, protocol.MethodPing, protocol.PingRequest{}, &pong); err != nil {
		s.Close()
		if why := c.whyRefused(ctx, refusal); why != nil {
			return nil, why
		}
		return nil, failWith(err, ErrUnreachable, "%s did not answer the ping over %s: %v", d.Name, rt.path, err)
	}
	if pong.Protocol != protocol.Version {
		s.Close()
		return nil, fail(ErrUnsupported, "%s speaks protocol version %d, this tool speaks %d", d.Name, pong.Protocol, protocol.Version)
	}
	return s, nil
}

// refusalWait is how long a failed ping waits for the device to say why
// it ended the session: the reason is sent before the session closes, so
// it is there at once when there is one.
const refusalWait = 2 * time.Second

// whyRefused is the device's reason for ending the session, as an Error,
// when it gave one.
func (c *Client) whyRefused(ctx context.Context, refusal <-chan string) error {
	timer := time.NewTimer(refusalWait)
	defer timer.Stop()
	var msg string
	select {
	case m, ok := <-refusal:
		if !ok {
			return nil
		}
		msg = m
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return nil
	}
	msg = strings.TrimPrefix(msg, "tailpaw: ")
	if strings.Contains(msg, "refused this key") || strings.Contains(msg, "pairing code") {
		e := fail(ErrAuthFailed, "%s", msg)
		e.Hint = fmt.Sprintf("to let this tool in, run `tailpaw agent pair` on the device and approve the key it shows; this tool's key is %s", c.Fingerprint())
		return e
	}
	return fail(ErrRemote, "%s", msg)
}

// classifyHandshake turns an SSH handshake failure into the client's codes.
//
// Only the device saying that it could not authenticate this tool is a
// refusal. x/crypto/ssh says "handshake failed" of every failure there, a
// timeout or a cut connection included, and those are the network's doing.
// Taken for a refusal, a slow tunnel's timeout had the race give up on the
// routes still running, a direct one that was about to answer among them,
// and had the error send someone off to pair a device that had refused
// nothing.
func classifyHandshake(err error, d registry.Device, rt route) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "host key mismatch"):
		e := fail(ErrHostKeyMismatch, "%s presented a different host key than the one paired with", d.Name)
		e.Hint = "someone may be answering in the device's place. Pair again only once you have made sure, on the device itself, that its host key is the one this tool paired with"
		return e
	case strings.Contains(msg, "unable to authenticate"):
		e := failWith(err, ErrAuthFailed, "%s refused this tool's key: it is not enrolled on the device, or no longer is", d.Name)
		e.Hint = "on the device, run `tailpaw agent pair`, then `tailpaw add --lan` here"
		return e
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		e := failWith(err, ErrTimeout, "the SSH handshake with %s over %s timed out", d.Name, rt.path)
		e.Retryable = true
		return e
	}
	e := failWith(err, ErrUnreachable, "the SSH handshake with %s over %s was cut short: %v", d.Name, rt.path, err)
	e.Retryable = true
	return e
}

// unreachable is the error for a device no route reached. What the routes
// came to decides which error it is: a device that answered but refused
// this tool is one thing, and silence another. Being refused and being
// offline look the same from outside, so the hint names both.
func (c *Client) unreachable(d registry.Device, attempts []Attempt, last error) error {
	if last == nil {
		last = fail(ErrUnreachable, "no route to %q is known", d.Name)
	}
	best := AsError(last)
	switch best.Code {
	case ErrUnreachable, ErrTimeout:
		// Silence: every route went unanswered.
		e := fail(ErrUnreachable, "cannot reach %q", d.Name)
		e.Cause, e.Retryable, e.Detail = best.Cause, true, attempts
		e.Hint = "is the device on, with `tailpaw agent run` or `tailpaw agent install`? To let this tool in, run `tailpaw agent pair` on the device"
		if len(attempts) == 0 {
			e.Hint = "nothing is known about where the device is on this LAN: run `tailpaw discover`, or pair the device again"
		}
		return e
	case ErrCanceled:
		return best
	}
	// The device answered: its answer stands as it is.
	best.Detail = attempts
	return best
}

// pinnedHostKey accepts exactly the paired fingerprint.
func pinnedHostKey(fingerprint string) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if got := ssh.FingerprintSHA256(key); got != fingerprint {
			return fmt.Errorf("host key mismatch: got %s, paired with %s", got, fingerprint)
		}
		return nil
	}
}

// Session is a verified connection to a device, however it was reached.
type Session struct {
	client *Client
	device registry.Device
	ssh    *ssh.Client
	rpc    *protocol.Conn
	path   registry.Path
	// addr is where the connection went: a LAN address, or a tailcat
	// address, which is a credential.
	addr string
	rtt  time.Duration
	// tunnel carried the connection; nil when it went over the LAN.
	tunnel *tunnel.Client
	// done is closed once the connection has ended, by either side.
	done chan struct{}

	closeOnce sync.Once
	doneOnce  sync.Once
	mu        sync.Mutex // guards sftp and device
	sftp      *sftp.Client
}

// Device is the device this session reaches, as last reported by it.
func (s *Session) Device() registry.Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.device
}

// Path is how the device was reached.
func (s *Session) Path() registry.Path { return s.path }

// RTT is how long connecting and the first round trip took.
func (s *Session) RTT() time.Duration { return s.rtt }

// Alive reports whether the connection is still up.
func (s *Session) Alive() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

// Done returns a channel that is closed once the connection has ended.
func (s *Session) Done() <-chan struct{} { return s.done }

// end marks the session ended, by whichever side noticed first: Close
// calls it before it touches anything, so that a session never counts as
// alive once it is being closed.
func (s *Session) end() {
	s.doneOnce.Do(func() { close(s.done) })
}

// Close ends the session. It is safe to call more than once.
func (s *Session) Close() {
	s.end()
	s.closeOnce.Do(func() {
		s.mu.Lock()
		sf := s.sftp
		s.sftp = nil
		s.mu.Unlock()
		if sf != nil {
			sf.Close() //nolint:errcheck // done with it
		}
		s.rpc.Close() //nolint:errcheck // tells the subsystem it is over
		s.ssh.Close() //nolint:errcheck
		if s.tunnel != nil {
			s.tunnel.Close()
		}
	})
}

// call is a typed RPC on the session's device.
func (s *Session) call(ctx context.Context, method string, params, result any) error {
	return s.rpc.Call(ctx, method, params, result)
}
