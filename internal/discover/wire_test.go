package discover

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

func TestProbeCodec(t *testing.T) {
	p := Probe{Nonce: NewNonce(), KeyFP: [32]byte{9, 8, 7}}
	b := MarshalProbe(p)
	if len(b) != 58 {
		t.Fatalf("probe is %d bytes, want 58", len(b))
	}
	// The header by hand, so the layout is pinned by more than round trips.
	want := append([]byte(magic), byte(TypeProbe), Version, 0)
	if !bytes.Equal(b[:headerLen], want) {
		t.Fatalf("header = %x, want %x", b[:headerLen], want)
	}
	got, err := ParseProbe(b)
	if err != nil {
		t.Fatalf("ParseProbe: %v", err)
	}
	if got != p {
		t.Fatalf("round trip: got %+v, want %+v", got, p)
	}
	// A client without a key sends all zero; that is a probe like any other.
	if got, err = ParseProbe(MarshalProbe(Probe{})); err != nil || got != (Probe{}) {
		t.Fatalf("zero probe: %+v, %v", got, err)
	}
}

func TestAnnounceCodec(t *testing.T) {
	a := Announce{Nonce: NewNonce(), Device: testDevice("aa")}
	a.Device.Pairing, a.Device.Known = true, true
	b, err := MarshalAnnounce(a)
	if err != nil {
		t.Fatalf("MarshalAnnounce: %v", err)
	}
	if len(b) > maxPacket {
		t.Fatalf("announce is %d bytes, over %d", len(b), maxPacket)
	}
	if typ, ver, flags := PacketType(b[7]), b[8], b[9]; typ != TypeAnnounce || ver != Version || flags != 0 {
		t.Fatalf("header type/version/flags = %v/%d/%#x", typ, ver, flags)
	}
	payload := b[headerLen+nonceLen:]
	if n := int(binary.LittleEndian.Uint16(payload)); n != len(payload)-2 {
		t.Fatalf("length field says %d, payload holds %d", n, len(payload)-2)
	}
	got, err := ParseAnnounce(b)
	if err != nil {
		t.Fatalf("ParseAnnounce: %v", err)
	}
	if got != a {
		t.Fatalf("round trip: got %+v, want %+v", got.Device, a.Device)
	}

	// Compact JSON, in the documented order, relay fields included.
	hk := "SHA256:" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	want := `{"id":"nodekey:aa","name":"desk","os":"windows","arch":"amd64","ver":"0.1.0","ssh":47474,` +
		`"derp":47475,"stun":47475,"derp_cert":"sha256-raw:` + strings.Repeat("ab", 32) + `",` +
		`"hk":"` + hk + `","pair":true,"known":true,"lan_mode":"both"}`
	if string(payload[2:]) != want {
		t.Fatalf("JSON:\n got  %s\n want %s", payload[2:], want)
	}

	// Without an embedded relay its fields are left out, not sent as zero.
	a.Device.DERP, a.Device.STUN, a.Device.DERPCert = 0, 0, ""
	b, err = MarshalAnnounce(a)
	if err != nil {
		t.Fatalf("MarshalAnnounce: %v", err)
	}
	if jsonNoRelay := string(b[headerLen+nonceLen+2:]); strings.Contains(jsonNoRelay, "derp") || strings.Contains(jsonNoRelay, "stun") {
		t.Fatalf("relay fields sent without a relay: %s", jsonNoRelay)
	}
	if got, err = ParseAnnounce(b); err != nil || got != a {
		t.Fatalf("round trip without relay: %+v, %v", got.Device, err)
	}
}

// announcePacket wraps a JSON payload as it is, so the tests can send what
// the codec must refuse.
func announcePacket(nonce [16]byte, payload string) []byte {
	b := make([]byte, headerLen+nonceLen+2+len(payload))
	putHeader(b, TypeAnnounce)
	copy(b[headerLen:], nonce[:])
	binary.LittleEndian.PutUint16(b[headerLen+nonceLen:], uint16(len(payload)&0xffff))
	copy(b[headerLen+nonceLen+2:], payload)
	return b
}

func deviceJSON(t *testing.T, d Device) string {
	t.Helper()
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatalf("marshaling device: %v", err)
	}
	return string(b)
}

func TestParseRejects(t *testing.T) {
	nonce := NewNonce()
	probe := MarshalProbe(Probe{Nonce: nonce})
	announce, err := MarshalAnnounce(Announce{Nonce: nonce, Device: testDevice("aa")})
	if err != nil {
		t.Fatal(err)
	}

	// What is wrong before the payload is wrong for both kinds of packet,
	// and for both parsers.
	corruptions := []struct {
		name   string
		change func(b []byte) []byte
	}{
		{"empty", func([]byte) []byte { return nil }},
		{"one byte", func(b []byte) []byte { return b[:1] }},
		{"header only", func(b []byte) []byte { return b[:headerLen] }},
		{"one byte short", func(b []byte) []byte { return b[:len(b)-1] }},
		{"one byte more", func(b []byte) []byte { return append(append([]byte{}, b...), 0) }},
		{"lower-case magic", func(b []byte) []byte { return append([]byte("tailpaw"), b[7:]...) }},
		{"wrong magic", func(b []byte) []byte { b = bytes.Clone(b); b[6] = 'X'; return b }},
		{"type zero", func(b []byte) []byte { b = bytes.Clone(b); b[7] = 0; return b }},
		{"type unknown", func(b []byte) []byte { b = bytes.Clone(b); b[7] = 9; return b }},
		{"version zero", func(b []byte) []byte { b = bytes.Clone(b); b[8] = 0; return b }},
		{"version two", func(b []byte) []byte { b = bytes.Clone(b); b[8] = 2; return b }},
		{"flags one", func(b []byte) []byte { b = bytes.Clone(b); b[9] = 1; return b }},
	}
	parsers := []struct {
		name  string
		parse func([]byte) (string, error)
	}{
		{"ParseProbe", func(b []byte) (string, error) {
			p, err := ParseProbe(b)
			return fmt.Sprintf("%+v", p), err
		}},
		{"ParseAnnounce", func(b []byte) (string, error) {
			a, err := ParseAnnounce(b)
			return a.Device.ID, err
		}},
	}
	for _, c := range corruptions {
		for _, p := range parsers {
			for _, orig := range [][]byte{probe, announce} {
				if got, err := p.parse(c.change(orig)); err == nil || !errors.Is(err, ErrMalformed) {
					t.Errorf("%s %s on the %d-byte packet: got %q, %v; want ErrMalformed", p.name, c.name, len(orig), got, err)
				}
			}
		}
	}
	// Each parser accepts only its own kind.
	if _, err := ParseProbe(announce); err == nil {
		t.Error("ParseProbe accepted an announce")
	}
	if _, err := ParseAnnounce(probe); err == nil {
		t.Error("ParseAnnounce accepted a probe")
	}

	hk := testDevice("aa").HK
	good := deviceJSON(t, testDevice("aa"))
	sum16 := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 16))
	// padded returns a well-formed announce JSON of exactly size bytes.
	head, tailOf := `{"id":"`, `","hk":"`+hk+`"}`
	padded := func(size int) string {
		s := head + strings.Repeat("x", size-len(head)-len(tailOf)) + tailOf
		if len(s) != size {
			t.Fatalf("padded JSON is %d bytes, want %d", len(s), size)
		}
		return s
	}
	payloads := []struct {
		name string
		json string
	}{
		{"not JSON", "hello"},
		{"JSON number", "47474"},
		{"JSON array", `[{"id":"nodekey:aa"}]`},
		{"JSON null", "null"},
		{"empty", ""},
		{"trailing garbage", good + "x"},
		{"two objects", good + good},
		{"over the limit", padded(MaxAnnounceJSON + 1)},
		{"no device", `{"name":"desk","hk":"` + hk + `"}`},
		{"empty device", `{"id":"","hk":"` + hk + `"}`},
		{"no host key", `{"id":"nodekey:aa"}`},
		{"empty host key", `{"id":"nodekey:aa","hk":""}`},
		{"host key without prefix", `{"id":"nodekey:aa","hk":"` + sum16 + `"}`},
		{"host key in MD5 form", `{"id":"nodekey:aa","hk":"MD5:ab:cd:ef:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f"}`},
		{"host key with a short sum", `{"id":"nodekey:aa","hk":"SHA256:` + sum16 + `"}`},
		{"host key padded", `{"id":"nodekey:aa","hk":"SHA256:` + base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)) + `"}`},
		{"host key not base64", `{"id":"nodekey:aa","hk":"SHA256:not*base64*"}`},
		{"port as text", `{"id":"nodekey:aa","hk":"` + hk + `","ssh":"47474"}`},
		{"pairing as number", `{"id":"nodekey:aa","hk":"` + hk + `","pair":1}`},
	}
	for _, p := range payloads {
		if _, err := ParseAnnounce(announcePacket(nonce, p.json)); err == nil || !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: ParseAnnounce error = %v, want ErrMalformed", p.name, err)
		}
	}

	// The length field has to match the datagram, and stay within the limit.
	withLength := func(n uint16) []byte {
		b := bytes.Clone(announce)
		binary.LittleEndian.PutUint16(b[headerLen+nonceLen:], n)
		return b
	}
	for _, c := range []struct {
		name string
		b    []byte
	}{
		{"no length", announce[:headerLen+nonceLen]},
		{"length one more", withLength(uint16(len(good) + 1))},
		{"length one less", withLength(uint16(len(good) - 1))},
		{"length over the limit", withLength(20000)},
	} {
		if _, err := ParseAnnounce(c.b); err == nil || !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: ParseAnnounce error = %v, want ErrMalformed", c.name, err)
		}
	}

	// The limit itself is not over it.
	if _, err := ParseAnnounce(announcePacket(nonce, padded(MaxAnnounceJSON))); err != nil {
		t.Errorf("announce of exactly %d bytes of JSON: %v", MaxAnnounceJSON, err)
	}
}

func FuzzParseProbe(f *testing.F) {
	f.Add(MarshalProbe(Probe{}))
	f.Add([]byte(magic))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParseProbe(b)
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("ParseProbe: %v, want ErrMalformed", err)
			}
			return
		}
		if out := MarshalProbe(p); !bytes.Equal(out, b) {
			t.Fatalf("round trip: %x became %x", b, out)
		}
	})
}

func FuzzParseAnnounce(f *testing.F) {
	announce, err := MarshalAnnounce(Announce{Nonce: NewNonce(), Device: testDevice("aa")})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(announce)
	f.Add(announcePacket([16]byte{}, "null"))
	f.Add(announcePacket([16]byte{}, strings.Repeat("x", 2048)))
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := ParseAnnounce(b)
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("ParseAnnounce: %v, want ErrMalformed", err)
			}
			return
		}
		// Whatever parses is something the codec would send and read back.
		out, err := MarshalAnnounce(a)
		if err != nil {
			t.Fatalf("parsed announce does not marshal: %v", err)
		}
		if len(out) > maxPacket {
			t.Fatalf("marshaled to %d bytes, over %d", len(out), maxPacket)
		}
		if back, err := ParseAnnounce(out); err != nil || back != a {
			t.Fatalf("round trip: %+v, %v from %+v", back.Device, err, a.Device)
		}
	})
}

func TestKeyFingerprint(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	fp, err := KeyFingerprint(pub)
	if err != nil {
		t.Fatalf("KeyFingerprint: %v", err)
	}
	if want := sha256.Sum256(pub.Marshal()); fp != want {
		t.Fatalf("fingerprint = %x, want SHA-256 of the wire form %x", fp, want)
	}
	if _, err := KeyFingerprint(nil); err == nil {
		t.Fatal("KeyFingerprint(nil) succeeded")
	}
}

func TestNewNonce(t *testing.T) {
	seen := map[[16]byte]bool{}
	for range 1000 {
		n := NewNonce()
		if n == ([16]byte{}) || seen[n] {
			t.Fatalf("nonce %x repeats or is zero", n)
		}
		seen[n] = true
	}
}

func TestMarshalAnnounceRefuses(t *testing.T) {
	cases := []struct {
		name   string
		change func(d *Device)
	}{
		{"no device", func(d *Device) { d.ID = "" }},
		{"no host key", func(d *Device) { d.HK = "" }},
		{"bad host key", func(d *Device) { d.HK = "SHA256:short" }},
		{"long id", func(d *Device) { d.ID = "nodekey:" + strings.Repeat("x", 2000) }},
		{"long name", func(d *Device) { d.Name = strings.Repeat("n", 2000) }},
	}
	for _, c := range cases {
		d := testDevice("aa")
		c.change(&d)
		if b, err := MarshalAnnounce(Announce{Device: d}); err == nil {
			t.Errorf("%s: marshaled to %d bytes", c.name, len(b))
		}
	}
}

func TestFitName(t *testing.T) {
	for _, name := range []string{
		strings.Repeat("a", 3000),
		strings.Repeat("设备", 1500),
		strings.Repeat(`<>&`, 1000),            // each character grows to six bytes in JSON
		strings.Repeat("\x01", 1000),           // ...and these to six as well
		"\xff\xfe" + strings.Repeat("x", 2000), // invalid UTF-8, which JSON spells out
	} {
		runes := []rune(name)
		d := testDevice("aa")
		d.Name = name
		if _, err := MarshalAnnounce(Announce{Device: d}); err == nil {
			t.Fatalf("a name of %d bytes fit without shortening", len(name))
		}
		fit := fitName(d)
		b, err := MarshalAnnounce(Announce{Device: fit})
		if err != nil {
			t.Fatalf("fitName left %d bytes of name, which does not fit: %v", len(fit.Name), err)
		}
		if len(b) > maxPacket {
			t.Fatalf("announce is %d bytes, over %d", len(b), maxPacket)
		}
		kept := len([]rune(fit.Name))
		if !utf8.ValidString(fit.Name) || fit.Name != string(runes[:kept]) {
			t.Fatalf("fitted name %q is not %d characters of the original", fit.Name, kept)
		}
		// As long as it can be: the next character does not fit.
		if kept < len(runes) {
			d.Name = string(runes[:kept+1])
			if _, err := MarshalAnnounce(Announce{Device: d}); err == nil {
				t.Fatalf("one more character fit: have %d", kept)
			}
		}
	}

	// A name that fits is left alone, and one that cannot help is not
	// shortened for a device that is too long regardless.
	d := testDevice("aa")
	if fit := fitName(d); fit != d {
		t.Fatalf("a fitting name was changed to %q", fit.Name)
	}
	d = testDevice(strings.Repeat("x", 2000))
	fit := fitName(d)
	if fit.Name != "" {
		t.Fatalf("name kept at %d bytes for a device that cannot fit", len(fit.Name))
	}
	if _, err := MarshalAnnounce(Announce{Device: fit}); err == nil {
		t.Fatal("a device with a 2000-byte id marshaled")
	}
}
