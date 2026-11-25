// Package discover finds Tailpaw agents on the LAN.
//
// The agent answers UDP probes on DefaultPort and the local tool sends them,
// so a device on the same LAN can be found without being told its address.
// That is what keeps a network with no internet usable at all. Broadcast
// reaches one broadcast domain only; beyond it the prober relies on addresses
// it was given.
//
// Nothing here authenticates anybody. An announce states an identity and a
// host key fingerprint; it proves neither, and anything on the LAN can send
// one. So an announce is a lead, not a guarantee: the SSH host key, pinned
// when the user pairs and checked on every connection after that, is what
// stands between a client and whoever else might answer a probe.
package discover

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/crypto/ssh"
)

// DefaultPort is the UDP port an agent answers probes on. It is also the TCP
// port it serves SSH on.
const DefaultPort = 47474

// MulticastGroup is the group probes go to when the prober is asked for
// multicast as well as broadcast.
const MulticastGroup = "239.255.47.47"

// Version is the wire format version of everything this package sends, and
// the only one it accepts.
const Version = 1

// MaxAnnounceJSON bounds the JSON in an announce, and with it what an agent
// can be made to send in reply to a probe of 58 bytes.
const MaxAnnounceJSON = 1024

// LAN modes a device reports in Device.LANMode.
const (
	LANModeBoth   = "both"   // SSH on the LAN and through a tunnel
	LANModeTunnel = "tunnel" // tunnel only
	LANModeDirect = "direct" // SSH on the LAN only
	LANModeOff    = "off"    // reachable in neither way
)

const (
	magic     = "TAILPAW"
	headerLen = len(magic) + 3 // magic, type, version, flags
	nonceLen  = 16
	// probeLen is the size of every probe: header, nonce, key fingerprint.
	probeLen = headerLen + nonceLen + sha256.Size
	// maxPacket is the size of the largest well-formed announce.
	maxPacket = headerLen + nonceLen + 2 + MaxAnnounceJSON
	// readBuf holds any datagram worth a look; a longer one is malformed
	// whatever it says.
	readBuf = 2048
)

var (
	multicastGroup   = netip.MustParseAddr(MulticastGroup)
	limitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})
)

// ErrMalformed is returned for a datagram that is not a well-formed packet of
// the requested type. Such a datagram is never answered.
var ErrMalformed = errors.New("discover: malformed packet")

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
}

// PacketType tells a probe from an announce.
type PacketType uint8

const (
	// TypeProbe is what a client sends to look for agents.
	TypeProbe PacketType = 1
	// TypeAnnounce is what an agent answers a probe with.
	TypeAnnounce PacketType = 2
)

func (t PacketType) String() string {
	switch t {
	case TypeProbe:
		return "probe"
	case TypeAnnounce:
		return "announce"
	}
	return fmt.Sprintf("PacketType(%d)", uint8(t))
}

// Probe is what the client broadcasts: a nonce the agent echoes, so a reply
// can be told apart from a stale or unsolicited announce, and the
// fingerprint of the client's SSH key, so the agent can say whether that key
// is enrolled. The fingerprint is all zero when the client has no key.
type Probe struct {
	Nonce [16]byte
	KeyFP [32]byte
}

// MarshalProbe encodes p.
func MarshalProbe(p Probe) []byte {
	b := make([]byte, probeLen)
	putHeader(b, TypeProbe)
	copy(b[headerLen:], p.Nonce[:])
	copy(b[headerLen+nonceLen:], p.KeyFP[:])
	return b
}

// ParseProbe decodes a probe. Anything that is not exactly a probe of this
// version is an error.
func ParseProbe(b []byte) (Probe, error) {
	nonce, payload, err := parseHeader(b, TypeProbe)
	if err != nil {
		return Probe{}, err
	}
	if len(payload) != sha256.Size {
		return Probe{}, malformed("probe is %d bytes, want %d", len(b), probeLen)
	}
	var p Probe
	p.Nonce = nonce
	copy(p.KeyFP[:], payload)
	return p, nil
}

// Device is an agent describing itself, as carried in an announce.
type Device struct {
	// ID is the device's tailcat node public key, the same text the pairing
	// string is built from. It identifies the device.
	ID string `json:"id"`
	// Name is what the user named the device, or its hostname.
	Name string `json:"name"`
	OS   string `json:"os"`
	Arch string `json:"arch"`
	// Ver is the agent's version.
	Ver string `json:"ver"`
	// SSH is the LAN port SSH is served on.
	SSH int `json:"ssh"`
	// DERP and STUN are the ports of the embedded relay; absent when the
	// device runs none.
	DERP int `json:"derp,omitempty"`
	STUN int `json:"stun,omitempty"`
	// DERPCert pins the relay's certificate, in tailcat's form.
	DERPCert string `json:"derp_cert,omitempty"`
	// HK is the fingerprint of the SSH host key, as ssh-keygen prints it.
	HK string `json:"hk"`
	// Pairing says a pairing window is open, so the device can be paired
	// over the LAN.
	Pairing bool `json:"pair"`
	// Known says the probing client's key is enrolled.
	Known bool `json:"known"`
	// LANMode is one of the LANMode constants.
	LANMode string `json:"lan_mode"`
}

// Announce is an agent's reply to a probe.
type Announce struct {
	// Nonce is the nonce of the probe being answered.
	Nonce  [16]byte
	Device Device
}

// MarshalAnnounce encodes a. It fails when the device does not fit in
// MaxAnnounceJSON bytes of JSON or would not parse back; fitName shortens a
// name for that.
func MarshalAnnounce(a Announce) ([]byte, error) {
	if err := a.Device.validate(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(a.Device)
	if err != nil {
		return nil, fmt.Errorf("discover: announce: %w", err)
	}
	if len(payload) > MaxAnnounceJSON {
		return nil, fmt.Errorf("discover: announce: %d bytes of JSON, over the limit of %d", len(payload), MaxAnnounceJSON)
	}
	b := make([]byte, headerLen+nonceLen+2+len(payload))
	putHeader(b, TypeAnnounce)
	copy(b[headerLen:], a.Nonce[:])
	binary.LittleEndian.PutUint16(b[headerLen+nonceLen:], uint16(len(payload)))
	copy(b[headerLen+nonceLen+2:], payload)
	return b, nil
}

// ParseAnnounce decodes an announce. It is strict on purpose: the datagram
// comes from whoever is on the LAN, so it has to be exactly an announce of
// this version holding one JSON object that names a device and its host key.
func ParseAnnounce(b []byte) (Announce, error) {
	nonce, payload, err := parseHeader(b, TypeAnnounce)
	if err != nil {
		return Announce{}, err
	}
	if len(payload) < 2 {
		return Announce{}, malformed("announce is %d bytes, too short for a length", len(b))
	}
	n := int(binary.LittleEndian.Uint16(payload))
	payload = payload[2:]
	if n > MaxAnnounceJSON {
		return Announce{}, malformed("announce holds %d bytes of JSON, over the limit of %d", n, MaxAnnounceJSON)
	}
	if n != len(payload) {
		return Announce{}, malformed("announce says %d bytes of JSON, datagram holds %d", n, len(payload))
	}
	var a Announce
	a.Nonce = nonce
	if err := json.Unmarshal(payload, &a.Device); err != nil {
		return Announce{}, malformed("announce JSON: %v", err)
	}
	if err := a.Device.validate(); err != nil {
		return Announce{}, err
	}
	return a, nil
}

// KeyFingerprint returns the probe field for an SSH public key: the SHA-256
// of its wire form, which is what Enrolled compares.
func KeyFingerprint(key ssh.PublicKey) ([32]byte, error) {
	if key == nil {
		return [32]byte{}, errors.New("discover: nil public key")
	}
	return sha256.Sum256(key.Marshal()), nil
}

// NewNonce returns a fresh nonce.
func NewNonce() [16]byte {
	var n [16]byte
	rand.Read(n[:]) // cannot fail; since Go 1.24 it crashes the program instead
	return n
}

func (d *Device) validate() error {
	if d.ID == "" {
		return malformed("announce names no device")
	}
	if !validHostKeyFP(d.HK) {
		return malformed("announce carries no valid host key fingerprint")
	}
	return nil
}

// validHostKeyFP reports whether s is what ssh.FingerprintSHA256 prints and
// ssh-keygen shows: "SHA256:" followed by the standard base64 of a SHA-256
// sum without its padding, 43 characters that may include "+" and "/".
func validHostKeyFP(s string) bool {
	enc, ok := strings.CutPrefix(s, "SHA256:")
	if !ok || len(enc) != hostKeyFPLen {
		return false
	}
	sum, err := base64.StdEncoding.DecodeString(enc + "=")
	return err == nil && len(sum) == sha256.Size
}

// hostKeyFPLen is the length of a SHA-256 sum in unpadded base64.
const hostKeyFPLen = (sha256.Size*8 + 5) / 6

func putHeader(b []byte, t PacketType) {
	copy(b, magic)
	b[len(magic)] = byte(t)
	b[len(magic)+1] = Version
	b[len(magic)+2] = 0 // flags: reserved
}

// parseHeader checks everything before the type-specific payload and returns
// the nonce and that payload.
func parseHeader(b []byte, want PacketType) (nonce [16]byte, payload []byte, err error) {
	switch {
	case len(b) < headerLen+nonceLen:
		return nonce, nil, malformed("%d bytes, too short for a header and a nonce", len(b))
	case string(b[:len(magic)]) != magic:
		return nonce, nil, malformed("bad magic")
	case PacketType(b[len(magic)]) != want:
		return nonce, nil, malformed("type %v, want %v", PacketType(b[len(magic)]), want)
	case b[len(magic)+1] != Version:
		return nonce, nil, malformed("version %d, want %d", b[len(magic)+1], Version)
	case b[len(magic)+2] != 0:
		return nonce, nil, malformed("flags %#x, want 0", b[len(magic)+2])
	}
	copy(nonce[:], b[headerLen:headerLen+nonceLen])
	return nonce, b[headerLen+nonceLen:], nil
}

// fitName returns d with the longest prefix of its name that keeps the
// announce within MaxAnnounceJSON. A name goes first because it is the one
// field with no bound of its own; when even an empty name is too long, that
// is for MarshalAnnounce to report.
func fitName(d Device) Device {
	if deviceJSONLen(d) <= MaxAnnounceJSON {
		return d
	}
	name := []rune(d.Name)
	d.Name = ""
	if deviceJSONLen(d) > MaxAnnounceJSON {
		return d
	}
	lo, hi := 0, len(name) // name[:lo] fits, name[:hi] does not
	for hi-lo > 1 {
		mid := (lo + hi) / 2
		d.Name = string(name[:mid])
		if deviceJSONLen(d) <= MaxAnnounceJSON {
			lo = mid
		} else {
			hi = mid
		}
	}
	d.Name = string(name[:lo])
	return d
}

func deviceJSONLen(d Device) int {
	b, err := json.Marshal(d)
	if err != nil {
		return MaxAnnounceJSON + 1
	}
	return len(b)
}
