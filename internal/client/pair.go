package client

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"tailpaw/internal/discover"
	"tailpaw/internal/protocol"
	"tailpaw/internal/registry"
	"tailpaw/internal/sshserver"
)

// Pairing over the LAN has no tunnel to prove anything, so it rests on a
// pairing code shown by the device and on the host key that the device
// announced: the SSH handshake verifies the device holds that key, and
// the code is what the device's operator typed in front of the person
// who is pairing. What keeps a fake SSH server on the LAN from collecting
// the code is the device's operator: the device shows the fingerprint of
// the key asking to enroll, and enrolls it only once that is approved.

// hintsFor is where a device is looked for on the LAN besides the
// broadcast: the addresses it was heard at before, and its name as a
// host name, which the system resolves on networks that have no DNS of
// their own (".local", on Windows 10 since 1703).
func hintsFor(d registry.Device) []string {
	hints := append([]string(nil), d.LANIPs...)
	if host := d.Hostname; host != "" {
		hints = append(hints, shortHost(host)+".local")
	}
	return hints
}

// shortHost is the first label of a host name.
func shortHost(host string) string { return strings.Split(strings.TrimSuffix(host, "."), ".")[0] }

// discover looks for devices on the LAN.
func (c *Client) discover(ctx context.Context, hints []string) ([]discover.Result, error) {
	fp, err := discover.KeyFingerprint(c.key.PublicKey())
	if err != nil {
		return nil, failWith(err, ErrInvalid, "the local key: %v", err)
	}
	if c.cfg.Probe != nil {
		results, err := c.cfg.Probe(ctx, fp, hints)
		if err != nil {
			return nil, failWith(err, ErrUnreachable, "discovering devices: %v", err)
		}
		return results, nil
	}
	p := &discover.Prober{Port: c.cfg.DiscoverPort, Timeout: c.cfg.DiscoverTimeout, Hints: hints, Logf: c.logf}
	results, err := p.Probe(ctx, fp)
	if err != nil {
		return nil, failWith(err, ErrUnreachable, "discovering devices: %v", err)
	}
	return results, nil
}

// Discover looks for devices on the LAN and tells which of them are
// already paired.
func (c *Client) Discover(ctx context.Context) ([]Discovered, error) {
	var hints []string
	for _, d := range c.reg.List() {
		hints = append(hints, hintsFor(d)...)
	}
	results, err := c.discover(ctx, hints)
	if err != nil {
		return nil, err
	}
	out := make([]Discovered, 0, len(results))
	for _, r := range results {
		d := Discovered{Result: r}
		if reg, ok := c.reg.ByID(r.Device.ID); ok {
			d.PairedAs = reg.Name
			// A paired device was heard at an address: the next connection
			// looks for it there too.
			c.hear(reg, []discover.Result{r})
		}
		out = append(out, d)
	}
	return out, nil
}

// Discovered is a device found on the LAN.
type Discovered struct {
	discover.Result
	// PairedAs names the registry entry for this device, or "" when the
	// local tool is not paired with it.
	PairedAs string `json:"paired_as"`
}

// pendingProbe is a LAN discovery under way, or finished.
type pendingProbe struct {
	done    chan struct{}
	results []discover.Result
	err     error
}

// startProbe starts looking for d on the LAN and returns at once. A
// probe that nobody waits for any more still ends by itself, within its
// own time.
func (c *Client) startProbe(_ context.Context, d registry.Device) *pendingProbe {
	p := &pendingProbe{done: make(chan struct{})}
	go func() {
		defer close(p.done)
		p.results, p.err = c.discover(context.Background(), hintsFor(d))
	}()
	return p
}

// wait returns the probe's results, or ctx.Err() if ctx ends first.
func (p *pendingProbe) wait(ctx context.Context) ([]discover.Result, error) {
	select {
	case <-p.done:
		return p.results, p.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// hear records where the device was heard on the LAN: at every address an
// announce came from, the nearest first. An announce proves nothing about
// who sent it, so it only adds candidates for the race, where the device
// still has to prove its host key.
func (c *Client) hear(d registry.Device, results []discover.Result) {
	heard := make([]discover.Result, 0, len(results))
	for _, r := range results {
		if r.Device.ID == d.ID && d.ID != "" || d.ID == "" && r.Device.HK == d.HostKey {
			heard = append(heard, r)
		}
	}
	if len(heard) == 0 {
		return
	}
	sort.SliceStable(heard, func(i, j int) bool { return heard[i].RTT < heard[j].RTT })
	ips := make([]string, 0, len(heard))
	for _, r := range heard {
		ip := r.Source.Addr().String()
		if !containsString(ips, ip) {
			ips = append(ips, ip)
		}
	}
	if err := c.reg.NoteLAN(d.Name, ips...); err != nil {
		c.logf("client: %v", err)
	}
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// PairLAN enrolls this tool's key with a device found on the LAN, using the
// pairing code its operator got from `tailpaw agent pair`, and stores the
// device. Name is what the device will call this tool; empty means the
// local host's name.
//
// The host key is taken from the device's announce, which is the first
// trust and could come from anyone on the LAN; the pairing code is what
// makes it the device's, since only the device's operator knows it.
func (c *Client) PairLAN(ctx context.Context, found Discovered, code, name string) (registry.Device, error) {
	if !found.Device.Pairing {
		return registry.Device{}, fail(ErrPairingRequired, "%s is not accepting pairings; run `tailpaw agent pair` on it", found.Device.Name)
	}
	if name == "" {
		name = c.localName()
	}
	addr := net.JoinHostPort(found.Source.Addr().String(), strconv.Itoa(found.Device.SSH))
	cc := &ssh.ClientConfig{
		User: name,
		Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			return []string{code}, nil
		})},
		HostKeyCallback: pinnedHostKey(found.Device.HK),
		Timeout:         handshakeBudget,
	}
	conn, err := ssh.Dial("tcp", addr, cc)
	if err != nil {
		if strings.Contains(err.Error(), "unable to authenticate") || strings.Contains(err.Error(), "handshake failed") {
			e := failWith(err, ErrAuthFailed, "%s refused the pairing code", found.Device.Name)
			e.Hint = "the code works once, only while the pairing window is open, and only if the device's operator approves the key"
			return registry.Device{}, e
		}
		return registry.Device{}, classifyHandshake(err, registry.Device{Name: found.Device.Name}, route{path: registry.PathLANDirect, addr: addr})
	}
	sess, err := conn.NewSession()
	if err != nil {
		conn.Close()
		return registry.Device{}, failWith(err, ErrRemote, "opening a session on %s: %v", addr, err)
	}
	if err := sess.RequestSubsystem(sshserver.TailpawSubsystem); err != nil {
		conn.Close()
		return registry.Device{}, failWith(err, ErrUnsupported, "%s does not offer the tailpaw subsystem: %v", found.Device.Name, err)
	}
	channel, err := protocol.SessionConn(sess)
	if err != nil {
		conn.Close()
		return registry.Device{}, failWith(err, ErrRemote, "the tailpaw subsystem: %v", err)
	}
	rpc := protocol.NewConn(channel, protocol.WithLogf(c.logf))
	var enrolled protocol.DeviceEnrollResult
	err = rpc.Call(ctx, protocol.MethodDeviceEnroll, protocol.DeviceEnrollRequest{Name: name, PublicKey: c.PublicKey()}, &enrolled)
	rpc.Close()  //nolint:errcheck // the connection is closing anyway
	conn.Close() //nolint:errcheck
	if err != nil {
		return registry.Device{}, AsError(err)
	}
	if enrolled.HostKey != found.Device.HK {
		return registry.Device{}, fail(ErrHostKeyMismatch, "%s announced one host key and enrolled with another", found.Device.Name)
	}
	d := registry.Device{
		Name: found.Device.Name, ID: found.Device.ID, HostKey: enrolled.HostKey,
		WANAddr: enrolled.Tunnel.WANAddr, LANAddr: enrolled.Tunnel.LANAddr,
		SSHPort:  found.Device.SSH,
		DERPPort: found.Device.DERP, STUNPort: found.Device.STUN, DERPCert: found.Device.DERPCert,
		LANIPs: []string{found.Source.Addr().String()}, PairedAt: time.Now(),
	}
	if err := c.reg.Put(d); err != nil {
		return d, failWith(err, ErrInvalid, "saving the device: %v", err)
	}
	// Prove the enrollment with the key, as every later connection will.
	s, err := c.connectOne(ctx, d, route{path: registry.PathLANDirect, addr: addr, lanIP: found.Source.Addr().String()})
	if err != nil {
		return d, err
	}
	defer s.Close()
	info, err := s.Info(ctx)
	if err != nil {
		return d, err
	}
	if info.PairedAs != name {
		return d, fail(ErrAuthFailed, "the device took the enrollment but does not recognize the key")
	}
	return s.Device(), nil
}
