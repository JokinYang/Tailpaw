package tunnel

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// IdentityFile is the identity file's name in the agent's data directory.
const IdentityFile = "identity.json"

// identityVersion is the only file version this code reads.
const identityVersion = 1

// ErrNoWANRegion is what addresses through the public relay come to when
// the device has not picked a relay region yet, which is the case until
// its first start with internet access.
var ErrNoWANRegion = errors.New("tunnel: the device has no public relay region yet")

// Identity is a device's tunnel identity, kept in identity.json:
//
//   - the node key and the pre-shared key every tunnel to the device is
//     built on: whoever holds both can reach the device through a relay;
//   - the public relay region chosen when the device first had internet
//     access, fixed from then on, because the address through the public
//     relay embeds it;
//   - the certificate of the embedded LAN relay, which clients pin.
//
// It is created once, by the first start, and never renewed: clients keep
// what the pairing string carried, and a new identity would orphan them all.
// A local tool holds none of this, only what pairing strings gave it.
type Identity struct {
	mu   sync.Mutex
	path string
	file identityFile
	priv *tailcat.PrivateKey // parsed from file.NodeKey and file.PresharedKey
	cert *DERPCert           // parsed from file.DERPCert and file.DERPKey
}

// identityFile is the JSON on disk. The keys are in the text form tailscale
// uses, "privkey:<hex>" and "psk:<hex>", which is also what a tailcat CLI
// user could check by eye.
type identityFile struct {
	Version      int    `json:"version"`
	NodeKey      string `json:"node_key"`
	PresharedKey string `json:"preshared_key"`
	// WANRegion is the public relay region, with all of its nodes. It is
	// null until one has been chosen.
	WANRegion *tailcfg.DERPRegion `json:"wan_region,omitempty"`
	// DERPCert and DERPKey are the embedded relay's certificate and
	// private key, PEM encoded. They are empty until the relay first runs.
	DERPCert string `json:"derp_cert,omitempty"`
	DERPKey  string `json:"derp_key,omitempty"`
}

// LoadOrCreateIdentity loads the identity at path, which is normally
// IdentityFile in the data directory, and creates it with new keys when
// there is none. The directory is created when missing; the file is
// readable by its owner only.
func LoadOrCreateIdentity(path string) (*Identity, error) {
	id := &Identity{path: path}
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(data, &id.file); err != nil {
			return nil, fmt.Errorf("tunnel: identity: parsing %s: %w", path, err)
		}
		if id.file.Version != identityVersion {
			return nil, fmt.Errorf("tunnel: identity: %s has version %d, want %d", path, id.file.Version, identityVersion)
		}
	case errors.Is(err, os.ErrNotExist):
		priv := tailcat.NewPrivateKey()
		id.file = identityFile{
			Version:      identityVersion,
			NodeKey:      textOf(priv.Private),
			PresharedKey: textOf(priv.Public.PresharedKey),
		}
		if err := id.saveLocked(); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("tunnel: identity: reading %s: %w", path, err)
	}
	if err := id.parseLocked(); err != nil {
		return nil, err
	}
	return id, nil
}

// parseLocked turns the text on disk into keys. id.mu is held.
func (id *Identity) parseLocked() error {
	var nodeKey key.NodePrivate
	if err := nodeKey.UnmarshalText([]byte(id.file.NodeKey)); err != nil {
		return fmt.Errorf("tunnel: identity: %s: node key: %w", id.path, err)
	}
	var psk tailcat.PresharedKey
	if err := psk.UnmarshalText([]byte(id.file.PresharedKey)); err != nil {
		return fmt.Errorf("tunnel: identity: %s: pre-shared key: %w", id.path, err)
	}
	id.priv = &tailcat.PrivateKey{Private: nodeKey, Public: tailcat.ConnInfo{
		ServerPublic:      tailcat.NodePublic{NodePublic: nodeKey.Public()},
		ServerDiscoPublic: tailcat.DiscoPublicForNode(nodeKey),
		PresharedKey:      psk,
		Region:            regionList(id.file.WANRegion),
	}}
	id.cert = nil
	if id.file.DERPCert != "" {
		cert, err := ParseDERPCert([]byte(id.file.DERPCert), []byte(id.file.DERPKey))
		if err != nil {
			return fmt.Errorf("tunnel: identity: %s: relay certificate: %w", id.path, err)
		}
		id.cert = cert
	}
	return nil
}

// saveLocked writes the identity. id.mu is held.
func (id *Identity) saveLocked() error {
	data, err := json.MarshalIndent(id.file, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if dir := filepath.Dir(id.path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("tunnel: identity: %w", err)
		}
	}
	// The temporary file is created so that only its owner may read it,
	// which is what the key needs all along: no moment exists at which the
	// pre-shared key is readable by another account.
	tmp, err := os.CreateTemp(filepath.Dir(id.path), filepath.Base(id.path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("tunnel: identity: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // a no-op once the rename below succeeded
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Close()
	} else {
		tmp.Close()
	}
	if err == nil {
		err = os.Rename(tmpName, id.path)
	}
	if err != nil {
		return fmt.Errorf("tunnel: identity: writing %s: %w", id.path, err)
	}
	return nil
}

// Key is the identity in tailcat's form, for a Server. The result must
// not be modified: the two servers of a device share it.
func (id *Identity) Key() *tailcat.PrivateKey {
	id.mu.Lock()
	defer id.mu.Unlock()
	return id.priv
}

// ID is the device's node public key as text, "nodekey:<hex>". It names
// the device in discovery announces and in the local tool's registry.
func (id *Identity) ID() string {
	id.mu.Lock()
	defer id.mu.Unlock()
	return id.priv.Public.ServerPublic.String()
}

// WANRegion is the public relay region the device fixed on, or nil while
// it has none.
func (id *Identity) WANRegion() *tailcfg.DERPRegion {
	id.mu.Lock()
	defer id.mu.Unlock()
	return cloneRegion(id.file.WANRegion)
}

// SetWANRegion fixes the public relay region and saves the identity. The
// address through the public relay changes with it, so clients paired
// before learn the new one from the device the next time they reach it
// over the LAN.
func (id *Identity) SetWANRegion(region *tailcfg.DERPRegion) error {
	if region == nil {
		return errors.New("tunnel: identity: no region to fix")
	}
	id.mu.Lock()
	defer id.mu.Unlock()
	old := id.file.WANRegion
	id.file.WANRegion = cloneRegion(region)
	if err := id.parseLocked(); err != nil {
		id.file.WANRegion = old
		return err
	}
	return id.saveLocked()
}

// WANAddr is the tailcat address through the public relay, which carries
// the relay's region so that a client needs no relay map. It fails with
// ErrNoWANRegion while the device has no region.
//
// The region goes in with at most two of its relay nodes (see
// trimRegion): the address is what a pairing string and its QR code are
// made of, and every node beyond the second makes those bigger for no
// gain in reach.
func (id *Identity) WANAddr() (string, error) {
	id.mu.Lock()
	defer id.mu.Unlock()
	if len(id.priv.Public.Region) == 0 {
		return "", ErrNoWANRegion
	}
	ci := id.priv.Public
	ci.RegionID = 0
	ci.Region = []*tailcfg.DERPRegion{trimRegion(ci.Region[0])}
	return string(ci.Addr()), nil
}

// maxRelayNodes is how many of a region's relay nodes an address carries.
const maxRelayNodes = 2

// trimRegion is region with at most maxRelayNodes of its nodes, leaving
// out the ones that only answer STUN: two relays are enough for a
// connection to survive one being down, and tailcat's own client builds
// its addresses the same way. The full region stays in the identity.
func trimRegion(region *tailcfg.DERPRegion) *tailcfg.DERPRegion {
	c := cloneRegion(region)
	var nodes []*tailcfg.DERPNode
	for _, n := range c.Nodes {
		if n != nil && !n.STUNOnly && len(nodes) < maxRelayNodes {
			nodes = append(nodes, n)
		}
	}
	if len(nodes) == len(c.Nodes) {
		return c
	}
	if len(nodes) == 0 {
		return c // nothing to trim down to; leave the region as it is
	}
	c.Nodes = nodes
	return c
}

// PairingAddr is the tailcat address a pairing string for this device
// carries: through the public relay once the device has one, and until
// then through its embedded relay, which reaches the device on its own
// LAN. derpPort and stunPort are the embedded relay's ports. There is
// none while the device has neither a public relay nor a certificate for
// an embedded one.
func (id *Identity) PairingAddr(derpPort, stunPort int) (string, bool) {
	if addr, err := id.WANAddr(); err == nil {
		return addr, true
	}
	if addr := id.LANAddr(derpPort, stunPort); addr != "" {
		return addr, true
	}
	return "", false
}

// LANAddr is the tailcat address through the embedded LAN relay as the
// device itself reaches it, over loopback. A client re-points the relay at
// the device's LAN address with RelayAddr, so what matters here is that
// the keys and the pre-shared key are the same as in WANAddr.
// derpPort and stunPort are the relay's ports. The result is empty while
// the device has no relay certificate, since it then has no relay.
func (id *Identity) LANAddr(derpPort, stunPort int) string {
	id.mu.Lock()
	defer id.mu.Unlock()
	if id.cert == nil {
		return ""
	}
	ci := id.priv.Public
	ci.RegionID = 0
	ci.Region = []*tailcfg.DERPRegion{LANRegion(loopback, derpPort, stunPort, id.certHashLocked())}
	return string(ci.Addr())
}

// DERPCert is the embedded relay's certificate, and reports whether the
// device has one.
func (id *Identity) DERPCert() (*DERPCert, bool) {
	id.mu.Lock()
	defer id.mu.Unlock()
	return id.cert, id.cert != nil
}

// DERPCertHash is the hex SHA-256 of the embedded relay's certificate,
// what clients pin. It is empty when the device has no certificate.
func (id *Identity) DERPCertHash() string {
	id.mu.Lock()
	defer id.mu.Unlock()
	return id.certHashLocked()
}

// certHashLocked is DERPCertHash. id.mu is held.
func (id *Identity) certHashLocked() string {
	if id.cert == nil {
		return ""
	}
	hash, err := id.cert.Hash()
	if err != nil {
		return ""
	}
	return hash
}

// EnsureDERPCert returns the embedded relay's certificate, generating and
// saving one when the device has none. The certificate is made once and
// kept: its hash is in every pairing string and discovery announce.
func (id *Identity) EnsureDERPCert() (*DERPCert, error) {
	id.mu.Lock()
	defer id.mu.Unlock()
	if id.cert != nil {
		return id.cert, nil
	}
	cert, err := GenerateDERPCert(DefaultDERPHostName)
	if err != nil {
		return nil, err
	}
	id.file.DERPCert, id.file.DERPKey = string(cert.CertPEM), string(cert.KeyPEM)
	if err := id.parseLocked(); err != nil {
		id.file.DERPCert, id.file.DERPKey = "", ""
		id.cert = nil
		return nil, err
	}
	if err := id.saveLocked(); err != nil {
		return nil, err
	}
	return id.cert, nil
}

// textOf is a key in its text form, "privkey:<hex>" or "psk:<hex>".
// Encoding a key cannot fail, so a failure here is a bug to crash on.
func textOf(v interface{ MarshalText() ([]byte, error) }) string {
	b, err := v.MarshalText()
	if err != nil {
		panic(err)
	}
	return string(b)
}

func regionList(r *tailcfg.DERPRegion) []*tailcfg.DERPRegion {
	if r == nil {
		return nil
	}
	return []*tailcfg.DERPRegion{cloneRegion(r)}
}

// cloneRegion copies a region, so that a caller cannot change the one an
// identity or a server holds.
func cloneRegion(r *tailcfg.DERPRegion) *tailcfg.DERPRegion {
	if r == nil {
		return nil
	}
	c := *r
	c.Nodes = make([]*tailcfg.DERPNode, len(r.Nodes))
	for i, n := range r.Nodes {
		if n != nil {
			cn := *n
			c.Nodes[i] = &cn
		}
	}
	return &c
}
