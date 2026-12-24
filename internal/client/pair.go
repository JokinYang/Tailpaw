package client

import (
	"cmp"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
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
	p := newProber(c, hints)
	results, err := p.Probe(ctx, fp)
	if err != nil {
		return nil, failWith(err, ErrUnreachable, "discovering devices: %v", err)
	}
	return results, nil
}

// newProber is the prober a discovery runs with. A variable, so that a
// test can see what a discovery was asked for.
var newProber = func(c *Client, hints []string) *discover.Prober {
	return &discover.Prober{Port: c.cfg.DiscoverPort, Timeout: c.cfg.DiscoverTimeout, Hints: hints, Multicast: c.cfg.DiscoverMulticast, Interfaces: c.cfg.DiscoverInterfaces, Logf: c.logf}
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

// Heard is a device found on the LAN, once: with every place it answered
// from. As JSON it is what `tailpaw discover --json` gives, where a device
// with several network connections is one entry and not several: taken one
// per answer, such a device looked like as many devices as it has
// connections.
type Heard struct {
	// Device is the device, as the fastest of its answers told it.
	Device discover.Device `json:"device"`
	// PairedAs names the registry entry for this device, or "" when the
	// local tool is not paired with it.
	PairedAs string `json:"paired_as,omitempty"`
	// Answers is where the device answered, fastest first: the first is
	// the one to go by, and the rest where else it is.
	Answers []Discovered `json:"answers"`
}

// DiscoverHeard looks for devices on the LAN, one entry for each, by name.
// Discover gives one entry for each place a device answered from.
func (c *Client) DiscoverHeard(ctx context.Context) ([]Heard, error) {
	found, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Device.Name < found[j].Device.Name })
	heard := HeardPerDevice(found)
	if heard == nil {
		heard = []Heard{} // no device is an empty list, not nothing
	}
	return heard, nil
}

// MarshalJSON is the device once, and each place it answered from without
// the device said over again.
func (h Heard) MarshalJSON() ([]byte, error) {
	type answer struct {
		Source netip.AddrPort `json:"source"`
		Via    string         `json:"via,omitempty"`
		RTT    time.Duration  `json:"rtt_ns"`
	}
	out := struct {
		Device   discover.Device `json:"device"`
		PairedAs string          `json:"paired_as,omitempty"`
		Answers  []answer        `json:"answers"`
	}{Device: h.Device, PairedAs: h.PairedAs, Answers: make([]answer, 0, len(h.Answers))}
	for _, a := range h.Answers {
		out.Answers = append(out.Answers, answer{Source: a.Source, Via: a.Via, RTT: a.RTT})
	}
	return json.Marshal(out)
}

// HeardPerDevice groups what Discover found by device: each one's addresses
// once each, its fastest answer to each, sorted by how fast they came
// back, the devices in the order found gave them. A device answers from
// every address of its that a probe reached, and a probe reaches an address
// more than once, by broadcast and by being sent to it: one with several
// network connections, which is the usual case, answers several times over,
// and that is one device and not several.
func HeardPerDevice(found []Discovered) []Heard {
	var out []Heard
	for _, f := range found {
		i := 0
		for i < len(out) && out[i].Answers[0].Device.ID != f.Device.ID {
			i++
		}
		if i == len(out) {
			out = append(out, Heard{})
		}
		h := &out[i]
		if j := slices.IndexFunc(h.Answers, func(a Discovered) bool { return a.Source.Addr() == f.Source.Addr() }); j >= 0 {
			if f.RTT < h.Answers[j].RTT {
				h.Answers[j] = f
			}
		} else {
			h.Answers = append(h.Answers, f)
		}
		if f.PairedAs != "" {
			h.PairedAs = f.PairedAs
		}
	}
	for i := range out {
		slices.SortStableFunc(out[i].Answers, func(a, b Discovered) int { return cmp.Compare(a.RTT, b.RTT) })
		out[i].Device = out[i].Answers[0].Device
	}
	return out
}

// PairLANAt is PairLAN with every address the device answered from: they are
// tried fastest first until one is the device. A failure of the network, a
// timeout, a connection cut short, moves on to the next address: the next
// one may answer. So does another device answering: whoever presents a
// host key of its own has shown that this address is not the device's,
// and the device's own address may be among the rest. That is how it is
// for a proxy's address taken for the device's, with this machine's own
// agent answering on it. Anything else is the device's own answer, the
// pairing code refused above all, and ends the trying.
func (c *Client) PairLANAt(ctx context.Context, answers []Discovered, code, name string) (registry.Device, error) {
	for i, found := range answers {
		d, err := c.PairLAN(ctx, found, code, name)
		if err == nil || i == len(answers)-1 {
			return d, err
		}
		switch AsError(err).Code {
		case ErrUnreachable, ErrTimeout, ErrHostKeyMismatch:
		default:
			return d, err
		}
	}
	return registry.Device{}, fail(ErrPairingRequired, "the device did not answer")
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
	rt := route{path: registry.PathLANDirect, addr: addr, lanIP: found.Source.Addr().String()}
	// An address nothing is at does not refuse: it says nothing for as long
	// as the system tries, and the device's next address waits.
	dialer := net.Dialer{Timeout: budget(rt.path)}
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return registry.Device{}, routeFailure(ctx, rt, err)
	}
	// From here on the caller's patience ends the connection. And until
	// the device has proved its host key, so does a budget: an address
	// that takes the connection and says nothing must not hold up the
	// device's next address. After that, what is waited for is the
	// device's operator approving this key, which takes as long as it
	// takes, as `tailpaw agent pair` says.
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	raw.SetDeadline(time.Now().Add(handshakeBudget)) //nolint:errcheck // one that cannot be set ends by itself
	cc := &ssh.ClientConfig{
		User: name,
		Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			return []string{code}, nil
		})},
		HostKeyCallback: func(network string, remote net.Addr, key ssh.PublicKey) error {
			err := pinnedHostKey(found.Device.HK)(network, remote, key)
			if err == nil {
				raw.SetDeadline(time.Time{}) //nolint:errcheck // the device's to answer in its own time
			}
			return err
		},
	}
	clientConn, chans, reqs, err := ssh.NewClientConn(raw, addr, cc)
	if err != nil {
		raw.Close()
		// Only the device saying that the code was no good is a refusal.
		// x/crypto/ssh says "handshake failed" of a timeout or a cut
		// connection too, and those are the network's: the code was not
		// judged, and another of the device's addresses may well answer.
		if strings.Contains(err.Error(), "unable to authenticate") {
			e := failWith(err, ErrAuthFailed, "%s refused the pairing code", found.Device.Name)
			e.Hint = "the code works once, only while the pairing window is open, and only if the device's operator approves the key"
			return registry.Device{}, e
		}
		return registry.Device{}, classifyHandshake(err, registry.Device{Name: found.Device.Name}, rt)
	}
	conn := ssh.NewClient(clientConn, chans, reqs)
	defer conn.Close() //nolint:errcheck // the connection is closing anyway
	sess, err := conn.NewSession()
	if err != nil {
		return registry.Device{}, failWith(err, ErrRemote, "opening a session on %s: %v", addr, err)
	}
	if err := sess.RequestSubsystem(sshserver.TailpawSubsystem); err != nil {
		return registry.Device{}, failWith(err, ErrUnsupported, "%s does not offer the tailpaw subsystem: %v", found.Device.Name, err)
	}
	channel, err := protocol.SessionConn(sess)
	if err != nil {
		return registry.Device{}, failWith(err, ErrRemote, "the tailpaw subsystem: %v", err)
	}
	rpc := protocol.NewConn(channel, protocol.WithLogf(c.logf))
	var enrolled protocol.DeviceEnrollResult
	raw.SetDeadline(time.Now().Add(handshakeBudget)) //nolint:errcheck // the device is asked one thing
	err = rpc.Call(ctx, protocol.MethodDeviceEnroll, protocol.DeviceEnrollRequest{Name: name, PublicKey: c.PublicKey()}, &enrolled)
	rpc.Close() //nolint:errcheck // the connection is closing anyway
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
	// By the name the device said it gave the key, and not the one asked
	// for: that is the same unless another client has it, as this tool's
	// own old entry does once it has lost its key and starts over. The key
	// is recognized all the same, under the other name.
	if info.PairedAs != enrolled.Name {
		return d, fail(ErrAuthFailed, "the device took the enrollment but does not recognize the key")
	}
	return s.Device(), nil
}
