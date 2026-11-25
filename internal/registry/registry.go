// Package registry keeps the devices the local tool is paired with, and the
// SSH key it presents to them.
//
// An entry is what a client needs to reach a device again without the
// pairing string at hand: the address the string carried, the host key it
// pins, and what past contacts taught about the best route. The address
// contains the device's pre-shared key, so devices.json is as secret as the
// pairing strings it came from. It is written atomically, so a crash cannot
// leave it half-edited.
package registry

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"tailpaw/internal/pairing"
	"tailpaw/internal/tunnel"
)

// Path is the route through which a device was reached.
type Path string

// The routes a client has to a device. They are stored as LastPath, which
// only decides the order in which they are tried.
const (
	PathLANDirect Path = "lan-direct" // SSH over the LAN
	PathTunnelWAN Path = "tunnel-wan" // tailcat through the public relay
	PathTunnelLAN Path = "tunnel-lan" // tailcat through the device's embedded relay
)

// maxLANIPs is how many LAN addresses are kept per device, the most recent
// first.
const maxLANIPs = 8

// Device is one paired device, as kept in devices.json.
type Device struct {
	Name    string `json:"name"`
	ID      string `json:"id"`       // device node public key text, "nodekey:<hex>"
	HostKey string `json:"host_key"` // "SHA256:…" — pinned; a mismatch is a hard error elsewhere
	// Hostname is the machine's own name, as the device reported it. A
	// paired device is looked for on the LAN as "<Hostname>.local".
	Hostname string `json:"hostname,omitempty"`
	// WANAddr is the tailcat address through the public relay. It holds
	// the device's pre-shared key, so it is a secret, and it is empty
	// until the device has picked a public relay region.
	WANAddr string `json:"wan_addr,omitempty"`
	// LANAddr is the tailcat address through the device's embedded LAN
	// relay, as the device itself reaches it: the same keys and pre-shared
	// key as WANAddr, with another relay. A client re-points the relay at
	// one of LANIPs. Empty when the device runs no embedded relay.
	LANAddr  string    `json:"lan_addr,omitempty"`
	SSHPort  int       `json:"ssh_port"`
	DERPPort int       `json:"derp_port,omitempty"` // 0 = no embedded relay
	STUNPort int       `json:"stun_port,omitempty"`
	DERPCert string    `json:"derp_cert,omitempty"`
	LANIPs   []string  `json:"lan_ips,omitempty"` // recent LAN addresses, most recent first
	LastPath Path      `json:"last_path,omitempty"`
	RTTMS    int64     `json:"rtt_ms,omitempty"`
	PairedAt time.Time `json:"paired_at"`
	LastOK   time.Time `json:"last_ok,omitzero"` // last successful contact
}

// BaseAddr is an address of the device's tunnel identity: through the
// public relay when it has one, else through the embedded one. Both carry
// the same keys and pre-shared key, which is what a client needs to build
// an address through any relay. It is empty for a device that serves no
// relay, which is reached over the LAN alone.
func (d Device) BaseAddr() string {
	if d.WANAddr != "" {
		return d.WANAddr
	}
	return d.LANAddr
}

// Update is what one successful contact taught about a device. Empty and
// zero fields leave the entry as it is, except for RTT, which is always
// that of the latest contact.
type Update struct {
	// Path is the route that worked. Empty leaves LastPath unchanged.
	Path Path
	// RTT is how long the contact took, in whole milliseconds.
	RTT time.Duration
	// LANIP is the device's LAN address the contact was made through. It
	// goes to the front of LANIPs.
	LANIP string
	// WANAddr is the device's current public-relay address, when it
	// reported one.
	WANAddr string
	// LANAddr is the device's current address through its embedded relay.
	LANAddr string
	// Hostname is the machine's own name, as the device reported it.
	Hostname string
	// The embedded relay's details, as the device reported them.
	DERPPort, STUNPort int
	DERPCert           string
}

var (
	ErrNotFound    = errors.New("registry: device not found")
	ErrDuplicateID = errors.New("registry: another device has the same id")
)

type fileFormat struct {
	Version int      `json:"version"`
	Devices []Device `json:"devices"`
}

// Registry is the device registry. It is safe for use by several goroutines.
type Registry struct {
	mu   sync.Mutex
	path string
	list []Device
	now  func() time.Time
}

// Open loads the registry at path. A missing or empty file gives an empty
// registry, which is written on the first change. An empty path gives a
// registry that is never written.
func Open(path string) (*Registry, error) {
	r := &Registry{path: path, now: time.Now}
	if path == "" {
		return r, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return r, nil
	}
	var f fileFormat
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("registry: parsing %s: %w", path, err)
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("registry: %s has version %d, want 1", path, f.Version)
	}
	r.list = f.Devices
	return r, nil
}

// List returns the devices, sorted by name.
func (r *Registry) List() []Device {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Device, 0, len(r.list))
	for _, d := range r.list {
		out = append(out, clone(d))
	}
	slices.SortFunc(out, func(a, b Device) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Get returns the device called name.
func (r *Registry) Get(name string) (Device, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if i := r.index(name); i >= 0 {
		return clone(r.list[i]), true
	}
	return Device{}, false
}

// ByID returns the device with this node public key text, "nodekey:<hex>".
// It matches discovery announcements against paired devices.
func (r *Registry) ByID(id string) (Device, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if id == "" {
		return Device{}, false
	}
	for _, d := range r.list {
		if d.ID == id {
			return clone(d), true
		}
	}
	return Device{}, false
}

// Put adds d or replaces the device of the same name. d must have a usable
// name and a host key, and its ID must belong to no other device; an empty
// ID takes no part in that check.
//
// It need not have a tunnel address. A device that serves neither relay
// has none, and is reached over the LAN only: a registry entry without an
// address is such a device, not a broken one.
//
// The entry is stored as given, except for PairedAt, which an existing
// device keeps and a new one gets from the clock. Everything else the old
// entry knew, such as its LAN addresses, is replaced by what d says.
func (r *Registry) Put(d Device) error {
	if err := pairing.ValidName(d.Name); err != nil {
		return err
	}
	if d.HostKey == "" {
		return fmt.Errorf("registry: device %q has no host key", d.Name)
	}
	d = clone(d)
	r.mu.Lock()
	defer r.mu.Unlock()
	at := -1
	for i, existing := range r.list {
		switch {
		case existing.Name == d.Name:
			at = i
		case d.ID != "" && existing.ID == d.ID:
			return fmt.Errorf("%w: %q and %q", ErrDuplicateID, existing.Name, d.Name)
		}
	}
	d.PairedAt = r.now().UTC()
	if at >= 0 && !r.list[at].PairedAt.IsZero() {
		d.PairedAt = r.list[at].PairedAt
	}
	if at >= 0 {
		r.list[at] = d
	} else {
		r.list = append(r.list, d)
	}
	return r.saveLocked()
}

// Remove forgets the device called name, and reports whether there was one.
func (r *Registry) Remove(name string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := r.index(name)
	if i < 0 {
		return false, nil
	}
	r.list = append(r.list[:i:i], r.list[i+1:]...)
	return true, r.saveLocked()
}

// Touch records that the device called name was reached, and what the
// contact taught (see Update). It fails with ErrNotFound when the device is
// not in the registry.
func (r *Registry) Touch(name string, upd Update) error {
	if upd.Path != "" && !upd.Path.known() {
		return fmt.Errorf("registry: unknown path %q", upd.Path)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	i := r.index(name)
	if i < 0 {
		return fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	d := &r.list[i]
	d.LastOK = r.now().UTC()
	if upd.Path != "" {
		d.LastPath = upd.Path
	}
	d.RTTMS = upd.RTT.Milliseconds()
	if upd.LANIP != "" {
		d.LANIPs = pushLANIP(d.LANIPs, upd.LANIP)
	}
	// A device may come back with another address or relay: the ones it
	// reports now are the ones to use.
	if upd.WANAddr != "" {
		d.WANAddr = upd.WANAddr
	}
	if upd.LANAddr != "" {
		d.LANAddr = upd.LANAddr
	}
	if upd.Hostname != "" {
		d.Hostname = upd.Hostname
	}
	if upd.DERPPort != 0 {
		d.DERPPort = upd.DERPPort
	}
	if upd.STUNPort != 0 {
		d.STUNPort = upd.STUNPort
	}
	if upd.DERPCert != "" {
		d.DERPCert = upd.DERPCert
	}
	return r.saveLocked()
}

// NoteLAN records LAN addresses the device was heard from, without that
// counting as a contact: a discovery announce says where the device is,
// not that it admitted this tool. The addresses go to the front of
// LANIPs, the first one first, ahead of what was only reported. It fails
// with ErrNotFound when the device is not in the registry.
func (r *Registry) NoteLAN(name string, ips ...string) error {
	return r.addLAN(name, ips, true)
}

// MergeLAN records LAN addresses the device reported as its own, without
// that counting as a contact. They go behind the addresses already known:
// a device lists every adapter it has, and where it was actually heard or
// reached says more than where it believes it could be. It fails with
// ErrNotFound when the device is not in the registry.
func (r *Registry) MergeLAN(name string, ips ...string) error {
	return r.addLAN(name, ips, false)
}

// addLAN is NoteLAN and MergeLAN: with front, each address goes to the
// front of LANIPs, the first one first; without, each goes to the back
// unless it is known.
func (r *Registry) addLAN(name string, ips []string, front bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := r.index(name)
	if i < 0 {
		return fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	d := &r.list[i]
	before := slices.Clone(d.LANIPs)
	if front {
		for i := len(ips) - 1; i >= 0; i-- {
			if net.ParseIP(ips[i]) == nil {
				continue
			}
			d.LANIPs = pushLANIP(d.LANIPs, ips[i])
		}
	} else {
		for _, ip := range ips {
			if net.ParseIP(ip) == nil || slices.Contains(d.LANIPs, ip) {
				continue
			}
			if len(d.LANIPs) < maxLANIPs {
				d.LANIPs = append(slices.Clone(d.LANIPs), ip)
			}
		}
	}
	if slices.Equal(before, d.LANIPs) {
		return nil // nothing to write
	}
	return r.saveLocked()
}

// index returns where the device called name is, or -1. The caller holds mu.
func (r *Registry) index(name string) int {
	return slices.IndexFunc(r.list, func(d Device) bool { return d.Name == name })
}

// known reports whether p is one of the routes a client has.
func (p Path) known() bool {
	switch p {
	case PathLANDirect, PathTunnelWAN, PathTunnelLAN:
		return true
	}
	return false
}

// pushLANIP puts ip in front of ips, dropping an older copy of it and
// whatever no longer fits. The result never shares memory with ips.
func pushLANIP(ips []string, ip string) []string {
	out := make([]string, 0, maxLANIPs)
	out = append(out, ip)
	for _, old := range ips {
		if old != ip && len(out) < maxLANIPs {
			out = append(out, old)
		}
	}
	return out
}

// clone copies d along with its LAN addresses, so that a Device handed out
// and one stored never share memory.
func clone(d Device) Device {
	d.LANIPs = slices.Clone(d.LANIPs)
	return d
}

func (r *Registry) saveLocked() error {
	if r.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(fileFormat{Version: 1, Devices: r.list}, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(r.path), filepath.Base(r.path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // a no-op once the rename below succeeded
	if _, err := tmp.Write(data); err == nil {
		err = tmp.Close()
	} else {
		tmp.Close()
	}
	if err == nil {
		err = os.Chmod(tmpName, 0o600)
	}
	if err == nil {
		err = os.Rename(tmpName, r.path)
	}
	return err
}

// FromPairing turns what a pairing string carried into a registry entry.
// now is when the pairing happened.
//
// The address goes to WANAddr or to LANAddr by the relay it names: the
// device's public one, or the one it embeds, which is the case for a
// device paired on its LAN before it ever picked a public relay.
//
// ID is empty when p.Addr does not parse; pairing.Validate rejects such an
// Info beforehand.
func FromPairing(p pairing.Info, now time.Time) Device {
	d := Device{
		Name:     p.Name,
		HostKey:  p.HostKey,
		SSHPort:  p.SSHPort,
		DERPPort: p.DERPPort,
		STUNPort: p.STUNPort,
		DERPCert: p.DERPCert,
		PairedAt: now.UTC(),
	}
	ci, err := tunnel.ParseAddr(p.Addr)
	if err != nil {
		d.WANAddr = string(p.Addr)
		return d
	}
	d.ID = ci.ServerPublic.String()
	if len(ci.Region) == 1 && tunnel.IsEmbeddedRelay(ci.Region[0]) {
		d.LANAddr = string(p.Addr)
	} else {
		d.WANAddr = string(p.Addr)
	}
	return d
}

// LoadOrGenerateKey returns the local tool's ed25519 SSH key, which is the
// identity devices enroll. The key is stored at path in OpenSSH private-key
// format, the format ssh-keygen and the system's own ssh read, readable by
// its owner only and written atomically. The directory is created when
// missing. An empty path gives a key that lives only as long as the
// process, which is enough for tests.
//
// A key that is there is never replaced: devices hold its public half, and
// a file that cannot be read is an error rather than a new key.
func LoadOrGenerateKey(path string) (ssh.Signer, error) {
	if path == "" {
		_, signer, err := newKey()
		return signer, err
	}
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		signer, err := ssh.ParsePrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("registry: key %s: %w", path, err)
		}
		return signer, nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("registry: key %s: %w", path, err)
	}
	block, signer, err := newKey()
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(path, pem.EncodeToMemory(block)); err != nil {
		return nil, fmt.Errorf("registry: key %s: %w", path, err)
	}
	return signer, nil
}

// newKey generates a key and returns it in both forms it is kept in: the
// OpenSSH private-key block, and a signer.
func newKey() (*pem.Block, ssh.Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("registry: generating key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "tailpaw")
	if err != nil {
		return nil, nil, fmt.Errorf("registry: generating key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("registry: generating key: %w", err)
	}
	return block, signer, nil
}

// writeFileAtomic writes data to path through a temporary file in the same
// directory, so that path holds either the old content or the new one.
func writeFileAtomic(path string, data []byte) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	// CreateTemp opens a new file that only its owner may read.
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // a no-op once the rename below succeeded
	if _, err := tmp.Write(data); err == nil {
		err = tmp.Close()
	} else {
		tmp.Close()
	}
	if err == nil {
		err = os.Chmod(tmpName, 0o600)
	}
	if err == nil {
		err = os.Rename(tmpName, path)
	}
	return err
}
