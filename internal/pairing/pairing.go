// Package pairing encodes the pairing string: the one credential a device
// hands to a client. It carries everything needed to reach the device later,
// including the tailcat pre-shared key, so the whole string is a bearer
// credential: whoever holds it can open a tunnel to the device.
//
// The device shows the string in its terminal and as a QR code; the client
// reads it back with Parse and keeps it in its device registry. Both ends
// share this format, which is why it is versioned: "v1" in the string is the
// only shape Parse accepts, so that a client never has to guess at a field.
package pairing

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/tailscale/tailcat"

	"tailpaw/internal/clients"
	"tailpaw/internal/tunnel"
)

// Scheme is the URL scheme of a pairing string.
const Scheme = "tailpaw"

// prefix is everything before the query: the scheme and the format version.
const prefix = Scheme + "://v1?"

// maxParamName is the longest parameter name Parse reports by name. A longer
// one is not echoed in an error, because a damaged string can leave the
// address where a name belongs.
const maxParamName = 8

// Info is what a pairing string carries. Zero relay fields mean the device
// runs no embedded relay.
type Info struct {
	Name string // device name
	// Addr is the device's tailcat address, and contains the secret: the
	// pre-shared key. It names whichever relay the device has: its public
	// one, which reaches it from anywhere, or, for a device that has
	// picked none yet, its embedded one, which reaches it on its own LAN.
	Addr    tailcat.Addr
	HostKey string // "SHA256:<base64>" (ssh.FingerprintSHA256 form)
	// SSHPort is the TCP port of SSH served directly on the LAN, or 0
	// when the device serves none and is reached through its relay only.
	SSHPort  int
	DERPPort int // 0 when the device has no embedded relay
	STUNPort int
	DERPCert string // hex sha256 of the relay certificate, "" when none
}

// hostKeyForm is the fingerprint as ssh-keygen prints it: the SHA-256 of the
// public key, base64 without padding.
var hostKeyForm = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

// Encode turns i into a pairing string. It does not validate: run Validate
// first, as the device does before it shows the string, because an invalid
// Info encodes into a string that Parse refuses.
func Encode(i Info) string {
	var b strings.Builder
	b.WriteString(prefix)
	b.WriteString("n=")
	b.WriteString(url.QueryEscape(i.Name))
	b.WriteString("&a=")
	b.WriteString(url.QueryEscape(string(i.Addr)))
	b.WriteString("&hk=")
	b.WriteString(url.QueryEscape(i.HostKey))
	b.WriteString("&p=")
	b.WriteString(strconv.Itoa(i.SSHPort))
	if i.DERPPort != 0 {
		b.WriteString("&d=")
		b.WriteString(strconv.Itoa(i.DERPPort))
	}
	if i.STUNPort != 0 {
		b.WriteString("&s=")
		b.WriteString(strconv.Itoa(i.STUNPort))
	}
	if i.DERPCert != "" {
		b.WriteString("&c=")
		b.WriteString(url.QueryEscape(i.DERPCert))
	}
	return b.String()
}

// Parse decodes a pairing string. It tolerates the whitespace and newlines
// that surround one pasted from a terminal or read from a QR code, and is
// strict about everything else: the scheme and version must be exactly
// "tailpaw://v1?", every parameter must appear once, an unknown parameter is
// rejected so that a typo cannot silently drop a field, and the values must
// pass Validate.
//
// Errors name parameters, never their values: the value of a is the secret.
func Parse(s string) (Info, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, prefix) {
		return Info{}, fmt.Errorf("pairing: not a %s pairing string", prefix)
	}
	var info Info
	seen := make(map[string]bool, 7)
	for n, pair := range strings.Split(s[len(prefix):], "&") {
		key, raw, ok := strings.Cut(pair, "=")
		if !ok || key == "" || raw == "" {
			return Info{}, fmt.Errorf("pairing: parameter %d is malformed, want name=value", n+1)
		}
		if len(key) > maxParamName {
			return Info{}, fmt.Errorf("pairing: parameter %d has an unknown name", n+1)
		}
		if seen[key] {
			return Info{}, fmt.Errorf("pairing: parameter %q appears twice", key)
		}
		seen[key] = true
		value, err := url.QueryUnescape(raw)
		if err != nil {
			return Info{}, fmt.Errorf("pairing: parameter %q: %w", key, err)
		}
		if err := info.set(key, value); err != nil {
			return Info{}, err
		}
	}
	for _, key := range []string{"n", "a", "hk", "p"} {
		if !seen[key] {
			return Info{}, fmt.Errorf("pairing: parameter %q is missing", key)
		}
	}
	if err := info.Validate(); err != nil {
		return Info{}, err
	}
	return info, nil
}

// set stores one parameter of a pairing string. The value is unescaped
// already; it is checked by Validate once all of them are in.
func (i *Info) set(key, value string) error {
	switch key {
	case "n":
		i.Name = value
	case "a":
		i.Addr = tailcat.Addr(value)
	case "hk":
		i.HostKey = value
	case "c":
		i.DERPCert = value
	case "p", "d", "s":
		port, ok := parsePort(value)
		if !ok {
			return fmt.Errorf("pairing: parameter %q is not a port number", key)
		}
		switch key {
		case "p":
			i.SSHPort = port
		case "d":
			i.DERPPort = port
		default:
			i.STUNPort = port
		}
	default:
		return fmt.Errorf("pairing: unknown parameter %q", key)
	}
	return nil
}

// Validate reports whether i is complete and well formed: a usable name, an
// address that carries both a server key and a pre-shared key, a host key
// fingerprint, a direct SSH port from 0 to 65535 (0 for none), and relay
// fields that are either all set or all absent. Parse checks it, and so
// should the device before it shows a pairing string.
func (i Info) Validate() error {
	// The error does not quote the name, as ValidName's does: in a damaged
	// string the name can hold the address.
	if err := ValidName(i.Name); err != nil {
		return errors.New("pairing: name is not a valid device name")
	}
	ci, err := tunnel.ParseAddr(i.Addr)
	if err != nil {
		return fmt.Errorf("pairing: address: %w", err)
	}
	// An address without a pre-shared key is not a credential: anyone who
	// learns the server key could then connect.
	if ci.ServerPublic.IsZero() {
		return errors.New("pairing: address has no server key")
	}
	if ci.PresharedKey.IsZero() {
		return errors.New("pairing: address has no pre-shared key")
	}
	if !hostKeyForm.MatchString(i.HostKey) {
		return errors.New("pairing: host key is not a SHA256 fingerprint")
	}
	if i.SSHPort < 0 || i.SSHPort > 65535 {
		return errors.New("pairing: ssh port must be from 0 to 65535")
	}
	if i.DERPPort != 0 {
		if err := validPort(i.DERPPort); err != nil {
			return fmt.Errorf("pairing: derp port: %w", err)
		}
	}
	if i.STUNPort != 0 {
		if err := validPort(i.STUNPort); err != nil {
			return fmt.Errorf("pairing: stun port: %w", err)
		}
	}
	// A zero relay port is an absent one, as in the string itself.
	if i.HasRelay() != (i.DERPPort != 0 || i.STUNPort != 0 || i.DERPCert != "") {
		return errors.New("pairing: the relay fields d, s and c must be all present or all absent")
	}
	if !i.HasRelay() {
		return nil
	}
	if !isLowerHex(i.DERPCert, 64) {
		return errors.New("pairing: relay certificate must be 64 lower-case hex digits")
	}
	return nil
}

// HasRelay reports whether the device runs an embedded LAN relay, which the
// three relay fields describe together. It is false when they are only
// partly set, which Validate rejects.
func (i Info) HasRelay() bool {
	return i.DERPPort != 0 && i.STUNPort != 0 && i.DERPCert != ""
}

// Redact makes a pairing string fit for a log. It keeps the shape, so that
// lines can still be told apart, but the values of a and c — the address
// with its pre-shared key, and the relay certificate pin — are cut to their
// first six characters followed by "…".
//
// It works on the text rather than on a parsed string, so that a damaged
// pairing string still loses its secrets; the two parameter names are
// therefore matched wherever they occur, not only after '?' or '&'. Only a
// whole pairing string is redacted: a bare tailcat address has no parameter
// to cut and comes back as it is.
func Redact(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for {
		i := secretAt(s)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i+2]) // the parameter name and its '='
		value := s[i+2:]
		if end := strings.IndexByte(value, '&'); end >= 0 {
			value = value[:end]
		}
		b.WriteString(value[:min(len(value), 6)])
		b.WriteString("…")
		s = s[i+2+len(value):]
	}
}

// secretAt returns where the value of the next secret parameter in s starts,
// or -1 when there is none.
func secretAt(s string) int {
	best := -1
	for _, name := range [...]string{"a=", "c="} {
		if i := strings.Index(s, name); i >= 0 && (best < 0 || i < best) {
			best = i
		}
	}
	return best
}

// ValidName reports whether name can name a device. The rules are those of
// clients.ValidName, so that a device is called the same on both sides.
func ValidName(name string) error {
	return clients.ValidName(name)
}

// parsePort reads a port written in digits only, as Encode writes it.
func parsePort(s string) (int, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

// validPort reports whether p can be a port.
func validPort(p int) error {
	if p < 1 || p > 65535 {
		return fmt.Errorf("%d is not a port from 1 to 65535", p)
	}
	return nil
}

// isLowerHex reports whether s is exactly n lower-case hex digits, the form
// relay certificates are pinned in.
func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
