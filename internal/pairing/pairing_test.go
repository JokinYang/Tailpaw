package pairing

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/tailscale/tailcat"
	"golang.org/x/crypto/ssh"
	"tailscale.com/tailcfg"

	"tailpaw/internal/tunnel"
)

// relayCert is a relay certificate pin in the form DERPCert.Hash produces.
const relayCert = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"

// relayRegion is a public relay's region, shaped like the ones in a DERP
// map: host names to resolve, and no certificate pin.
func relayRegion() *tailcfg.DERPRegion {
	return &tailcfg.DERPRegion{
		RegionID:   3,
		RegionCode: "hkg",
		Nodes: []*tailcfg.DERPNode{{
			Name:     "3a",
			RegionID: 3,
			HostName: "derp3.example.com",
			IPv4:     "203.0.113.7",
			IPv6:     "2001:db8::7",
			DERPPort: 443,
			STUNPort: 3478,
		}},
	}
}

// hostKey is a host key fingerprint, as the agent reports it.
func hostKey(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.FingerprintSHA256(signer.PublicKey())
}

// testInfo is a valid Info with an embedded relay, built the way the device
// builds one: the address comes from a real tailcat identity.
func testInfo(t *testing.T) Info {
	t.Helper()
	k := tailcat.NewPrivateKey()
	return Info{
		Name:     "bench-pc",
		Addr:     tunnel.SynthesizeAddr(k.Public, relayRegion()),
		HostKey:  hostKey(t),
		SSHPort:  47474,
		DERPPort: 47475,
		STUNPort: 47476,
		DERPCert: relayCert,
	}
}

// query builds a pairing string from raw parameters.
func query(pairs ...string) string {
	return prefix + strings.Join(pairs, "&")
}

func TestRoundTripWithRelay(t *testing.T) {
	want := testInfo(t)
	s := Encode(want)
	if !strings.HasPrefix(s, "tailpaw://v1?n=bench-pc&a=") {
		t.Errorf("Encode = %q", s)
	}
	// The parameters come in the documented order, each where it is
	// expected: that is what makes the format one shape rather than several.
	last := -1
	for _, part := range []string{"&a=", "&hk=SHA256%3A", "&p=47474", "&d=47475", "&s=47476", "&c=" + relayCert} {
		i := strings.Index(s, part)
		if i <= last {
			t.Errorf("%q is missing or out of order in %s", part, Redact(s))
		}
		last = i
	}
	got, err := Parse(s)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got != want {
		t.Errorf("Parse returned %+v, want %+v", got, want)
	}
	if !got.HasRelay() {
		t.Error("HasRelay is false with all three relay fields set")
	}
}

func TestRoundTripWithoutRelay(t *testing.T) {
	want := testInfo(t)
	want.DERPPort, want.STUNPort, want.DERPCert = 0, 0, ""
	s := Encode(want)
	if strings.Contains(s, "&d=") || strings.Contains(s, "&s=") || strings.Contains(s, "&c=") {
		t.Errorf("Encode = %q; want no relay fields", s)
	}
	got, err := Parse(s)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got != want || got.HasRelay() {
		t.Errorf("Parse returned %+v", got)
	}
	// The string survives a QR code or a terminal: whitespace around it is
	// tolerated.
	for _, ws := range []string{"", "\n", "\r\n", "  \t", " ", " \n\r\t"} {
		if got, err := Parse(ws + s + ws); err != nil || got != want {
			t.Errorf("Parse with surrounding %q = %+v, %v", ws, got, err)
		}
	}
}

// TestDeviceRecipe builds a pairing string from a running embedded relay,
// the way the agent does, and takes it apart the way the client does: the
// LAN address is synthesized from the parsed pairing address and the relay
// details the string carries.
func TestDeviceRecipe(t *testing.T) {
	d, err := tunnel.StartEmbeddedDERP(context.Background(), tunnel.DERPConfig{
		DERPAddr: "127.0.0.1:0",
		STUNAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("StartEmbeddedDERP: %v", err)
	}
	t.Cleanup(func() { d.Close() })

	k := tailcat.NewPrivateKey()
	info := Info{
		Name:     "bench-pc",
		Addr:     tunnel.SynthesizeAddr(k.Public, relayRegion()),
		HostKey:  hostKey(t),
		SSHPort:  47474,
		DERPPort: d.DERPPort(),
		STUNPort: d.STUNPort(),
		DERPCert: d.CertHash(),
	}
	if err := info.Validate(); err != nil {
		t.Fatalf("a pairing string built from a relay is not valid: %v", err)
	}
	got, err := Parse(Encode(info))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got != info {
		t.Errorf("the round trip changed the Info: %+v", got)
	}

	wan, err := tunnel.ParseAddr(got.Addr)
	if err != nil {
		t.Fatal(err)
	}
	if want := k.Public.ServerPublic.String(); wan.ServerPublic.String() != want {
		t.Errorf("server key = %s, want %s", wan.ServerPublic, want)
	}
	// The client swaps in the LAN relay it found on the network.
	lanIP := netip.MustParseAddr("192.168.1.20")
	lan, err := tunnel.ParseAddr(tunnel.SynthesizeAddr(wan, d.Region(lanIP)))
	if err != nil {
		t.Fatal(err)
	}
	if lan.ServerPublic != wan.ServerPublic || !lan.ServerDiscoPublic.Equal(wan.ServerDiscoPublic) || !lan.PresharedKey.Equal(wan.PresharedKey) {
		t.Error("synthesizing the LAN address lost part of the identity")
	}
	node := lan.Region[0].Nodes[0]
	if node.IPv4 != lanIP.String() || node.DERPPort != got.DERPPort || node.STUNPort != got.STUNPort || node.CertName != "sha256-raw:"+got.DERPCert {
		t.Errorf("LAN relay node = %+v", node)
	}
}

func TestParseRejects(t *testing.T) {
	info := testInfo(t)
	// base is the query of a valid pairing string, one parameter each.
	base := strings.Split(strings.TrimPrefix(Encode(info), prefix), "&")
	const n, a, hk, p, d, s, c = 0, 1, 2, 3, 4, 5, 6
	without := func(drop ...int) []string {
		var out []string
		for j, kv := range base {
			if !contains(drop, j) {
				out = append(out, kv)
			}
		}
		return out
	}
	with := func(i int, kv string) []string {
		out := append([]string(nil), base...)
		out[i] = kv
		return out
	}
	plus := func(kv ...string) []string { return append(append([]string(nil), base...), kv...) }
	value := func(i int) string { _, v, _ := strings.Cut(base[i], "="); return v }

	// Addresses of real identities that lack a key: both parse, and neither
	// may pass.
	bare := tailcat.NewPrivateKey().Public
	bare.PresharedKey = tailcat.PresharedKey{}
	noPSK := "a=" + string(tunnel.SynthesizeAddr(bare, relayRegion()))
	bare = tailcat.NewPrivateKey().Public
	bare.ServerPublic, bare.ServerDiscoPublic = tailcat.NodePublic{}, tailcat.DiscoPublic{}
	noServer := "a=" + string(tunnel.SynthesizeAddr(bare, relayRegion()))
	all := strings.Join(base, "&")

	for _, tc := range []struct {
		name string
		in   string
		want string // a fragment of the error
	}{
		{"an empty string", "", "not a"},
		{"not a pairing string", "hello there", "not a"},
		{"only the prefix", prefix, "malformed"},
		{"another scheme", "http://v1?" + all, "not a"},
		{"an upper-case scheme", "TAILPAW://v1?" + all, "not a"},
		{"another version", "tailpaw://v2?" + all, "not a"},
		{"no authority", "tailpaw:v1?" + all, "not a"},
		{"no question mark", "tailpaw://v1&" + all, "not a"},
		{"a path", "tailpaw://v1/x?" + all, "not a"},
		{"a fragment", prefix + all + "#x", "relay certificate"},
		{"trailing junk", prefix + all + " junk", "relay certificate"},
		{"a line break between parameters", query(base[:p]...) + "\n&" + query(base[p:]...)[len(prefix):], "host key"},
		{"missing n", query(without(n)...), `"n" is missing`},
		{"missing a", query(without(a)...), `"a" is missing`},
		{"missing hk", query(without(hk)...), `"hk" is missing`},
		{"missing p", query(without(p)...), `"p" is missing`},
		{"an unknown parameter", query(plus("x=1")...), `unknown parameter "x"`},
		{"a mistyped parameter", query(with(hk, "hkk="+value(hk))...), `unknown parameter "hkk"`},
		{"a long unknown name", query(plus(strings.Repeat("k", 40) + "=1")...), "unknown name"},
		{"a parameter twice", query(plus("n=bench-pc")...), `"n" appears twice`},
		{"an empty parameter", query(plus("")...), "malformed"},
		{"a parameter without '='", query(plus("n")...), "malformed"},
		{"a parameter without a value", query(with(n, "n=")...), "malformed"},
		{"a parameter without a name", query(plus("=1")...), "malformed"},
		{"a bad escape", query(with(n, "n=%zz")...), `parameter "n"`},
		{"a name that is only whitespace", query(with(n, "n=%20")...), "name"},
		{"a name that is too long", query(with(n, "n="+strings.Repeat("a", 64))...), "name"},
		{"a name with a space", query(with(n, "n=my%20pc")...), "name"},
		{"a name starting with a dash", query(with(n, "n=-pc")...), "name"},
		{"a name with a slash", query(with(n, "n=pc%2F1")...), "name"},
		{"an address that is text", query(with(a, "a=hello")...), "address"},
		{"an address without the 'tc' prefix", query(with(a, "a=x"+strings.TrimPrefix(value(a), "tc"))...), "address"},
		{"a truncated address", query(with(a, "a="+value(a)[:60])...), "address"},
		{"an address without a pre-shared key", query(with(a, noPSK)...), "no pre-shared key"},
		{"an address without a server key", query(with(a, noServer)...), "no server key"},
		{"a short host key", query(with(hk, "hk=SHA256%3A"+strings.Repeat("A", 42))...), "host key"},
		{"a padded host key", query(with(hk, base[hk]+"%3D")...), "host key"},
		{"a lower-case host key prefix", query(with(hk, "hk=sha256"+strings.TrimPrefix(value(hk), "SHA256"))...), "host key"},
		{"an MD5 host key", query(with(hk, "hk=MD5%3A"+strings.TrimPrefix(value(hk), "SHA256%3A"))...), "host key"},
		{"a port too large", query(with(p, "p=65536")...), "ssh port"},
		{"a negative port", query(with(p, "p=-1")...), "not a port number"},
		{"a port with a sign", query(with(p, "p=%2B22")...), "not a port number"},
		{"a port that is not a number", query(with(p, "p=abc")...), "not a port number"},
		{"a port with a decimal point", query(with(p, "p=22.5")...), "not a port number"},
		{"derp port zero", query(with(d, "d=0")...), "all present or all absent"},
		{"derp port too large", query(with(d, "d=70000")...), "derp port"},
		{"stun port too large", query(with(s, "s=70000")...), "stun port"},
		{"stun port not a number", query(with(s, "s=stun")...), "not a port number"},
		{"only d", query(without(s, c)...), "all present or all absent"},
		{"only s", query(without(d, c)...), "all present or all absent"},
		{"only c", query(without(d, s)...), "all present or all absent"},
		{"d and s", query(without(c)...), "all present or all absent"},
		{"d and c", query(without(s)...), "all present or all absent"},
		{"s and c", query(without(d)...), "all present or all absent"},
		{"a short certificate", query(with(c, "c="+relayCert[:63])...), "relay certificate"},
		{"a long certificate", query(with(c, "c="+relayCert+"0")...), "relay certificate"},
		{"an upper-case certificate", query(with(c, "c="+strings.ToUpper(relayCert))...), "relay certificate"},
		{"a certificate that is not hex", query(with(c, "c="+strings.ReplaceAll(relayCert, "a", "g"))...), "relay certificate"},
		{"a certificate in tailcat's form", query(with(c, "c=sha256-raw%3A"+relayCert)...), "relay certificate"},
	} {
		got, err := Parse(tc.in)
		if err == nil {
			t.Errorf("%s: Parse accepted %s", tc.name, Redact(tc.in))
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Parse error = %v; want it to mention %q", tc.name, err, tc.want)
		}
		if got != (Info{}) {
			t.Errorf("%s: Parse returned %+v along with an error", tc.name, got)
		}
		// None of the errors carries the address: one is shown to a user or
		// written to a log as it is.
		if strings.Contains(err.Error(), value(a)[6:]) {
			t.Errorf("%s: the error carries the address: %v", tc.name, err)
		}
	}
}

// TestParseErrorsCarryNoSecret puts the address where each other parameter's
// value belongs, as a damaged string can: an error is shown and logged as it
// is, so none of them may quote it.
func TestParseErrorsCarryNoSecret(t *testing.T) {
	base := strings.Split(strings.TrimPrefix(Encode(testInfo(t)), prefix), "&")
	addr := strings.TrimPrefix(base[1], "a=") // base[1] is the address itself
	for i, kv := range base {
		if i == 1 {
			continue
		}
		pairs := append([]string(nil), base...)
		key, _, _ := strings.Cut(kv, "=")
		pairs[i] = key + "=" + addr
		_, err := Parse(query(pairs...))
		if err == nil {
			t.Errorf("parameter %s with the address as its value parsed", key)
			continue
		}
		for _, chunk := range []string{addr[:16], addr[len(addr)/2 : len(addr)/2+16], addr[len(addr)-16:]} {
			if strings.Contains(err.Error(), chunk) {
				t.Errorf("parameter %s: the error quotes the address: %v", key, err)
			}
		}
	}
}

func TestValidate(t *testing.T) {
	valid := testInfo(t)
	if err := valid.Validate(); err != nil {
		t.Fatalf("a complete Info does not validate: %v", err)
	}
	if err := (Info{}).Validate(); err == nil {
		t.Error("the zero Info validates")
	}
	// Encode writes whatever it is given; whatever is wrong with it, the
	// result does not parse back.
	for _, tc := range []struct {
		name string
		mut  func(*Info)
	}{
		{"no name", func(i *Info) { i.Name = "" }},
		{"no address", func(i *Info) { i.Addr = "" }},
		{"no host key", func(i *Info) { i.HostKey = "" }},
		{"a negative ssh port", func(i *Info) { i.SSHPort = -1 }},
		{"an ssh port too large", func(i *Info) { i.SSHPort = 65536 }},
		{"no derp port", func(i *Info) { i.DERPPort = 0 }},
		{"no stun port", func(i *Info) { i.STUNPort = 0 }},
		{"no certificate", func(i *Info) { i.DERPCert = "" }},
		{"a certificate that is not hex", func(i *Info) { i.DERPCert = strings.ToUpper(relayCert) }},
	} {
		i := valid
		tc.mut(&i)
		if err := i.Validate(); err == nil {
			t.Errorf("%s: Validate passed", tc.name)
		}
		if _, err := Parse(Encode(i)); err == nil {
			t.Errorf("%s: Parse accepted the encoding of an invalid Info", tc.name)
		}
	}
	// A relay is described by all three relay fields or by none.
	half := valid
	half.DERPCert = ""
	if half.HasRelay() {
		t.Error("HasRelay is true with only two relay fields set")
	}
}

func TestRedact(t *testing.T) {
	info := testInfo(t)
	s := Encode(info)
	got := Redact(s)
	want := prefix + "n=bench-pc&a=" + string(info.Addr[:6]) + "…&hk=" + url.QueryEscape(info.HostKey) +
		"&p=47474&d=47475&s=47476&c=" + relayCert[:6] + "…"
	if got != want {
		t.Errorf("Redact =\n%s\nwant\n%s", got, want)
	}
	if strings.Contains(got, string(info.Addr[6:])) {
		t.Error("the redacted string still carries the address")
	}
	if Redact(got) != got {
		t.Error("Redact is not idempotent")
	}

	// A damaged string still loses its secrets: here the '?' went missing.
	damaged := strings.Replace(s, "?", "", 1)
	if r := Redact(damaged); strings.Contains(r, string(info.Addr[6:])) || strings.Contains(r, relayCert[6:]) {
		t.Errorf("Redact left a secret in a damaged string: %s", r)
	}
	// A value ends at '&' or at the end of the string, and a short one is
	// still marked as cut.
	if got := Redact("tailpaw://v1?n=x&a=tc12345678&c=abcdef01"); got != "tailpaw://v1?n=x&a=tc1234…&c=abcdef…" {
		t.Errorf("Redact = %q", got)
	}
	if got := Redact("tailpaw://v1?a=tc&c="); got != "tailpaw://v1?a=tc…&c=…" {
		t.Errorf("Redact = %q", got)
	}
	// What is not a pairing string comes back as it is: a bare address has
	// no parameter to cut.
	if got := Redact(string(info.Addr)); got != string(info.Addr) {
		t.Errorf("Redact changed a bare address")
	}
	if got := Redact("no secrets here"); got != "no secrets here" {
		t.Errorf("Redact = %q", got)
	}
}

func TestValidName(t *testing.T) {
	for _, name := range []string{"a", "bench-pc", "PC_01.x", strings.Repeat("a", 63)} {
		if err := ValidName(name); err != nil {
			t.Errorf("ValidName(%q) = %v", name, err)
		}
	}
	for _, name := range []string{"", strings.Repeat("a", 64), "-pc", "pc-", "_pc", "pc.", "my pc", "pc/1", "pc:1", "电脑", "pc\n"} {
		if err := ValidName(name); err == nil {
			t.Errorf("ValidName(%q) passed", name)
		}
	}
}

// contains reports whether v is in list.
func contains(list []int, v int) bool {
	for _, i := range list {
		if i == v {
			return true
		}
	}
	return false
}
