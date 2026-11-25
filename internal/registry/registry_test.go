package registry

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"golang.org/x/crypto/ssh"
	"tailscale.com/tailcfg"

	"tailpaw/internal/pairing"
	"tailpaw/internal/tunnel"
)

// t0 is where the clock of a test registry starts.
var t0 = time.Date(2026, 11, 25, 9, 0, 0, 0, time.UTC)

// open returns an in-memory registry whose clock stands still.
func open(t *testing.T) *Registry {
	t.Helper()
	r, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	r.now = func() time.Time { return t0 }
	return r
}

// openFile returns a registry backed by a file in a fresh directory, and the
// path of that file.
func openFile(t *testing.T) (*Registry, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "devices.json")
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	r.now = func() time.Time { return t0 }
	return r, path
}

// device is an entry that Put accepts.
func device(name, id string) Device {
	return Device{
		Name:     name,
		ID:       "nodekey:" + id,
		HostKey:  "SHA256:" + strings.Repeat("A", 43),
		WANAddr:  "tc" + strings.Repeat(id, 40),
		SSHPort:  47474,
		PairedAt: t0,
	}
}

// sameDevice compares two entries, times by the moment they name.
func sameDevice(a, b Device) bool {
	return a.Name == b.Name && a.ID == b.ID && a.HostKey == b.HostKey && a.WANAddr == b.WANAddr &&
		a.LANAddr == b.LANAddr && a.Hostname == b.Hostname &&
		a.SSHPort == b.SSHPort && a.DERPPort == b.DERPPort && a.STUNPort == b.STUNPort && a.DERPCert == b.DERPCert &&
		slices.Equal(a.LANIPs, b.LANIPs) && a.LastPath == b.LastPath && a.RTTMS == b.RTTMS &&
		a.PairedAt.Equal(b.PairedAt) && a.LastOK.Equal(b.LastOK)
}

func sameList(a, b []Device) bool {
	return slices.EqualFunc(a, b, sameDevice)
}

func names(ds []Device) []string {
	var out []string
	for _, d := range ds {
		out = append(out, d.Name)
	}
	return out
}

func TestPutGetAndList(t *testing.T) {
	r := open(t)
	a, b := device("alpha", "aa"), device("beta", "bb")
	a.LANIPs = []string{"192.168.1.10", "192.168.1.11"}
	for _, d := range []Device{b, a} {
		if err := r.Put(d); err != nil {
			t.Fatalf("Put %s: %v", d.Name, err)
		}
	}
	if got := names(r.List()); !slices.Equal(got, []string{"alpha", "beta"}) {
		t.Errorf("List = %v", got)
	}
	got, ok := r.Get("alpha")
	if !ok || !sameDevice(got, a) {
		t.Errorf("Get = %+v, %v", got, ok)
	}
	if _, ok := r.Get("gamma"); ok {
		t.Error("Get found a device that was never put")
	}
	if got, ok := r.ByID(a.ID); !ok || got.Name != "alpha" {
		t.Errorf("ByID = %+v, %v", got, ok)
	}
	if _, ok := r.ByID("nodekey:zz"); ok {
		t.Error("ByID found a key that was never put")
	}
	if _, ok := r.ByID(""); ok {
		t.Error("ByID(\"\") found something")
	}

	// What is handed out is a copy: changing it does not change the
	// registry, in either direction.
	list := r.List()
	list[0].Name = "changed"
	list[0].LANIPs[0] = "10.0.0.1"
	if got, _ := r.Get("alpha"); got.Name != "alpha" || got.LANIPs[0] != "192.168.1.10" {
		t.Errorf("changing List's result changed the registry: %+v", got)
	}
	c := device("gamma", "cc")
	if err := r.Put(c); err != nil {
		t.Fatal(err)
	}
	c.ID = "nodekey:changed"
	if got, _ := r.Get("gamma"); got.ID != "nodekey:cc" {
		t.Errorf("changing a Device after Put changed the registry: %+v", got)
	}
}

func TestPersistAcrossOpen(t *testing.T) {
	r, path := openFile(t)
	a, b := device("alpha", "aa"), device("beta", "bb")
	for _, d := range []Device{b, a} {
		if err := r.Put(d); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Touch("beta", Update{Path: PathTunnelLAN, RTT: 12 * time.Millisecond, LANIP: "192.168.1.20", DERPPort: 47475}); err != nil {
		t.Fatal(err)
	}
	want := r.List()

	again, err := Open(path)
	if err != nil {
		t.Fatalf("reopening: %v", err)
	}
	if got := again.List(); !sameList(got, want) {
		t.Errorf("after reopening:\ngot  %+v\nwant %+v", got, want)
	}
	if got, ok := again.ByID(a.ID); !ok || !sameDevice(got, a) {
		t.Errorf("ByID after reopening = %+v, %v", got, ok)
	}

	// The file has the version 1 envelope, is private, and no temporary
	// file is left next to it.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f fileFormat
	if err := json.Unmarshal(data, &f); err != nil || f.Version != 1 || len(f.Devices) != 2 {
		t.Errorf("file = %s\nerror: %v", data, err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "devices.json" {
		t.Errorf("the directory holds %d entries, want just devices.json", len(entries))
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("file mode = %v, want 0600", info.Mode().Perm())
		}
	}
}

func TestOpenEmptyAndMissing(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "devices.json")
	r, err := Open(missing)
	if err != nil {
		t.Fatalf("Open on a missing file: %v", err)
	}
	if len(r.List()) != 0 || r.List() == nil {
		t.Errorf("List = %#v, want an empty list", r.List())
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Error("Open created the file")
	}
	// Reading changes nothing: only a change to the registry writes.
	if err := os.WriteFile(missing, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := Open(missing); err != nil || len(r.List()) != 0 {
		t.Errorf("Open on an empty file = %v, %d devices", err, len(r.List()))
	}
	if _, err := r.Remove("nothing"); err != nil {
		t.Errorf("Remove of what is not there: %v", err)
	}
	if info, err := os.Stat(missing); err != nil || info.Size() != 0 {
		t.Errorf("a registry that did not change was written: %v, %d bytes", err, info.Size())
	}
}

func TestRejectsUnknownFileVersion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"a later version", `{"version":2,"devices":[]}`},
		{"no version", `{"devices":[]}`},
		{"not JSON", `nope`},
		{"a device of the wrong shape", `{"version":1,"devices":[{"name":7}]}`},
	} {
		path := filepath.Join(t.TempDir(), "devices.json")
		if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
			t.Fatal(err)
		}
		r, err := Open(path)
		if err == nil || r != nil {
			t.Errorf("%s: Open = %v, %v", tc.name, r, err)
		}
	}
	// A version 1 file without devices is fine.
	path := filepath.Join(t.TempDir(), "devices.json")
	if err := os.WriteFile(path, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err != nil {
		t.Errorf("Open on {\"version\":1}: %v", err)
	}
}

func TestPutValidation(t *testing.T) {
	r, path := openFile(t)
	alpha := device("alpha", "aa")
	if err := r.Put(alpha); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		d    Device
		want error // nil: any error
	}{
		{"an empty name", device("", "bb"), nil},
		{"a name that is too long", device(strings.Repeat("a", 64), "bb"), nil},
		{"a name with a space", device("my device", "bb"), nil},
		{"no host key", func() Device { d := device("beta", "bb"); d.HostKey = ""; return d }(), nil},
		{"the id of another device", func() Device { d := device("beta", "aa"); return d }(), ErrDuplicateID},
	} {
		err := r.Put(tc.d)
		if err == nil {
			t.Errorf("%s: Put passed", tc.name)
			continue
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: Put = %v; want %v", tc.name, err, tc.want)
		}
	}
	if _, ok := r.Get("beta"); ok {
		t.Error("a rejected device is in the registry")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Errorf("a rejected Put changed the file: %v", err)
	}

	// A device may be put again with its own id.
	if err := r.Put(alpha); err != nil {
		t.Errorf("Put of the same device again: %v", err)
	}
	// A device that has no public relay yet, paired on a LAN without
	// internet access, is stored on the strength of its LAN relay address.
	lanOnly := device("beta", "bb")
	lanOnly.WANAddr, lanOnly.LANAddr = "", "tclan"+strings.Repeat("bb", 20)
	lanOnly.Hostname = "beta-box"
	if err := r.Put(lanOnly); err != nil {
		t.Fatalf("Put of a device with only a LAN address: %v", err)
	}
	if got, _ := r.Get("beta"); !sameDevice(got, lanOnly) || got.BaseAddr() != lanOnly.LANAddr {
		t.Errorf("a LAN-only device came back as %+v", got)
	}
	if got, _ := r.Get("alpha"); got.BaseAddr() != alpha.WANAddr {
		t.Errorf("BaseAddr of a device with a public address = %q", got.BaseAddr())
	}
	// A device that serves no relay at all has no address of either kind.
	// It is reached over the LAN, at the addresses it was heard at, and
	// is as much a paired device as any other.
	noRelay := device("gamma", "cc")
	noRelay.WANAddr, noRelay.LANIPs = "", []string{"192.168.1.30"}
	if err := r.Put(noRelay); err != nil {
		t.Errorf("Put of a device with no relay: %v", err)
	}
	if got, _ := r.Get("gamma"); !sameDevice(got, noRelay) || got.BaseAddr() != "" {
		t.Errorf("a device without a relay came back as %+v", got)
	}
	if (Device{}).BaseAddr() != "" {
		t.Error(`BaseAddr of a zero Device is not ""`)
	}
	// An empty id takes no part in the check: two such devices coexist,
	// and neither is found by id.
	bare := device("beta", "bb")
	bare.ID = ""
	if err := r.Put(bare); err != nil {
		t.Errorf("Put with an empty id: %v", err)
	}
	gamma := device("gamma", "cc")
	gamma.ID = ""
	if err := r.Put(gamma); err != nil {
		t.Errorf("Put of a second device with an empty id: %v", err)
	}
	if _, ok := r.ByID(""); ok {
		t.Error(`ByID("") found a device`)
	}
	// Forgetting alpha frees its id for another device.
	if ok, err := r.Remove("alpha"); !ok || err != nil {
		t.Fatalf("Remove = %v, %v", ok, err)
	}
	if err := r.Put(device("delta", "aa")); err != nil {
		t.Errorf("Put with the id of a removed device: %v", err)
	}
}

func TestPutKeepsPairedAt(t *testing.T) {
	r := open(t)
	alpha := device("alpha", "aa")
	if err := r.Put(alpha); err != nil {
		t.Fatal(err)
	}
	now := t0.Add(time.Hour)
	r.now = func() time.Time { return now }

	// Pairing again brings the entry up to date, but it is still the
	// pairing of t0.
	repaired := alpha
	repaired.HostKey = "SHA256:" + strings.Repeat("B", 43)
	repaired.LANIPs = []string{"192.168.1.5"}
	if err := r.Put(repaired); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.Get("alpha"); !got.PairedAt.Equal(t0) || got.HostKey != repaired.HostKey || !slices.Equal(got.LANIPs, repaired.LANIPs) {
		t.Errorf("after pairing again: %+v", got)
	}
	// A new device pairs now.
	beta := device("beta", "bb")
	if err := r.Put(beta); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.Get("beta"); !got.PairedAt.Equal(now) {
		t.Errorf("a new device paired at %s, want %s", got.PairedAt, now)
	}
}

func TestTouch(t *testing.T) {
	r := open(t)
	if err := r.Put(device("alpha", "aa")); err != nil {
		t.Fatal(err)
	}
	if err := r.Touch("beta", Update{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("Touch of an unknown device = %v", err)
	}
	if err := r.Touch("alpha", Update{Path: "lan"}); err == nil {
		t.Error("Touch accepted a path that is not one of the routes")
	}

	// A contact that taught nothing still records that it happened.
	if err := r.Touch("alpha", Update{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.Get("alpha"); !got.LastOK.Equal(t0) || got.LastPath != "" || got.RTTMS != 0 || len(got.LANIPs) != 0 {
		t.Errorf("after an empty Update: %+v", got)
	}

	now := t0.Add(time.Minute)
	r.now = func() time.Time { return now }
	upd := Update{
		Path:     PathTunnelLAN,
		RTT:      12*time.Millisecond + 300*time.Microsecond,
		LANIP:    "192.168.1.9",
		WANAddr:  "tcnew",
		DERPPort: 47475,
		STUNPort: 47476,
		DERPCert: strings.Repeat("ab", 32),
	}
	if err := r.Touch("alpha", upd); err != nil {
		t.Fatal(err)
	}
	got, _ := r.Get("alpha")
	if !got.LastOK.Equal(now) || got.LastPath != PathTunnelLAN || got.RTTMS != 12 ||
		!slices.Equal(got.LANIPs, []string{"192.168.1.9"}) || got.WANAddr != "tcnew" ||
		got.DERPPort != 47475 || got.STUNPort != 47476 || got.DERPCert != upd.DERPCert {
		t.Errorf("after Update: %+v", got)
	}

	// An Update without an address or relay details leaves those alone,
	// while the round-trip time is that of the latest contact.
	if err := r.Touch("alpha", Update{Path: PathLANDirect, LANIP: "192.168.1.10"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.Get("alpha"); got.WANAddr != "tcnew" || got.DERPPort != 47475 || got.DERPCert != upd.DERPCert ||
		got.RTTMS != 0 || got.LastPath != PathLANDirect || !slices.Equal(got.LANIPs, []string{"192.168.1.10", "192.168.1.9"}) {
		t.Errorf("after a second Update: %+v", got)
	}

	// LAN addresses are kept most recent first, without repeats, and at
	// most eight of them.
	for _, ip := range []string{"192.168.1.11", "192.168.1.12", "192.168.1.10"} {
		if err := r.Touch("alpha", Update{LANIP: ip}); err != nil {
			t.Fatal(err)
		}
	}
	got, _ = r.Get("alpha")
	if want := []string{"192.168.1.10", "192.168.1.12", "192.168.1.11", "192.168.1.9"}; !slices.Equal(got.LANIPs, want) {
		t.Errorf("LANIPs = %v, want %v", got.LANIPs, want)
	}
	for i := 20; i < 27; i++ {
		if err := r.Touch("alpha", Update{LANIP: "192.168.1." + strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	// Seven more make eleven; the three oldest are gone, and 10 is still
	// ahead of where it would be had it not been touched again.
	got, _ = r.Get("alpha")
	if want := []string{"192.168.1.26", "192.168.1.25", "192.168.1.24", "192.168.1.23", "192.168.1.22", "192.168.1.21", "192.168.1.20", "192.168.1.10"}; !slices.Equal(got.LANIPs, want) {
		t.Errorf("LANIPs = %v, want %v", got.LANIPs, want)
	}
}

func TestNoteLAN(t *testing.T) {
	r, path := openFile(t)
	if err := r.Put(device("alpha", "aa")); err != nil {
		t.Fatal(err)
	}
	if err := r.NoteLAN("beta", "192.168.1.5"); !errors.Is(err, ErrNotFound) {
		t.Errorf("NoteLAN of an unknown device = %v", err)
	}
	// A discovery announce says where a device is, not that it admitted
	// this tool: LastOK stays as it was.
	if err := r.NoteLAN("alpha", "192.168.1.5", "not an address", "192.168.1.6"); err != nil {
		t.Fatal(err)
	}
	got, _ := r.Get("alpha")
	if !slices.Equal(got.LANIPs, []string{"192.168.1.5", "192.168.1.6"}) || !got.LastOK.IsZero() || got.LastPath != "" {
		t.Errorf("after NoteLAN: %+v", got)
	}
	before, _ := os.ReadFile(path)
	if err := r.NoteLAN("alpha", "192.168.1.5"); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.Get("alpha"); !slices.Equal(got.LANIPs, []string{"192.168.1.5", "192.168.1.6"}) {
		t.Errorf("NoteLAN moved an address that was already first: %v", got.LANIPs)
	}
	// A later contact still puts its address first.
	if err := r.Touch("alpha", Update{LANIP: "192.168.1.6"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.Get("alpha"); !slices.Equal(got.LANIPs, []string{"192.168.1.6", "192.168.1.5"}) || !got.LastOK.Equal(t0) {
		t.Errorf("after NoteLAN and Touch: %+v", got)
	}
	_ = before
}

func TestRemove(t *testing.T) {
	r, path := openFile(t)
	for _, name := range []string{"alpha", "beta"} {
		if err := r.Put(device(name, name)); err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := r.Remove("alpha"); !ok || err != nil {
		t.Fatalf("Remove = %v, %v", ok, err)
	}
	if _, ok := r.Get("alpha"); ok {
		t.Error("the removed device is still there")
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := r.Remove("alpha"); ok || err != nil {
		t.Errorf("removing twice = %v, %v", ok, err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Errorf("removing what is not there wrote the file: %v", err)
	}
	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(again.List()); !slices.Equal(got, []string{"beta"}) {
		t.Errorf("after reopening: %v", got)
	}
}

func TestFromPairing(t *testing.T) {
	k := tailcat.NewPrivateKey()
	region := &tailcfg.DERPRegion{
		RegionID:   3,
		RegionCode: "hkg",
		Nodes: []*tailcfg.DERPNode{{
			Name: "3a", RegionID: 3, HostName: "derp3.example.com",
			IPv4: "203.0.113.7", IPv6: "2001:db8::7", DERPPort: 443, STUNPort: 3478,
		}},
	}
	hostKey := "SHA256:" + strings.Repeat("A", 43)
	cert := strings.Repeat("ab", 32)
	now := time.Date(2026, 11, 25, 10, 30, 0, 0, time.FixedZone("CST", 8*3600))

	withRelay := pairing.Info{
		Name:     "bench-pc",
		Addr:     tunnel.SynthesizeAddr(k.Public, region),
		HostKey:  hostKey,
		SSHPort:  47474,
		DERPPort: 47475,
		STUNPort: 47476,
		DERPCert: cert,
	}
	want := Device{
		Name:     "bench-pc",
		ID:       k.Public.ServerPublic.String(),
		HostKey:  hostKey,
		WANAddr:  string(withRelay.Addr),
		SSHPort:  47474,
		DERPPort: 47475,
		STUNPort: 47476,
		DERPCert: cert,
		PairedAt: now.UTC(),
	}
	if got := FromPairing(withRelay, now); !sameDevice(got, want) {
		t.Errorf("FromPairing = %+v\nwant %+v", got, want)
	}
	if !strings.HasPrefix(want.ID, "nodekey:") || len(want.ID) != len("nodekey:")+64 {
		t.Errorf("ID = %q; want nodekey:<hex>", want.ID)
	}

	// Without a relay the entry carries no relay details.
	noRelay := withRelay
	noRelay.DERPPort, noRelay.STUNPort, noRelay.DERPCert = 0, 0, ""
	got := FromPairing(noRelay, now)
	if got.DERPPort != 0 || got.STUNPort != 0 || got.DERPCert != "" {
		t.Errorf("FromPairing = %+v; want no relay details", got)
	}

	// An address that does not parse gives an entry without an id.
	broken := noRelay
	broken.Addr = "not an address"
	if got := FromPairing(broken, now); got.ID != "" || got.WANAddr != "not an address" {
		t.Errorf("FromPairing = %+v; want no id", got)
	}

	// The whole way: a pairing string becomes an entry that the registry
	// takes as it is, relay or not.
	want.PairedAt = t0 // Put stamps a new entry with the registry's clock
	bareEntry := want
	bareEntry.DERPPort, bareEntry.STUNPort, bareEntry.DERPCert = 0, 0, ""
	r := open(t)
	for _, tc := range []struct {
		info pairing.Info
		want Device
	}{{withRelay, want}, {noRelay, bareEntry}} {
		parsed, err := pairing.Parse(pairing.Encode(tc.info))
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Put(FromPairing(parsed, now)); err != nil {
			t.Fatalf("Put: %v", err)
		}
		if d, ok := r.ByID(tc.want.ID); !ok || !sameDevice(d, tc.want) {
			t.Errorf("ByID = %+v, %v\nwant %+v", d, ok, tc.want)
		}
	}
}

func TestDeviceJSONShape(t *testing.T) {
	data, err := json.Marshal(device("alpha", "aa"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"name":"alpha"`, `"id":"nodekey:aa"`, `"paired_at":"2026-11-25T09:00:00Z"`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("Device JSON lacks %s: %s", want, data)
		}
	}
	for _, absent := range []string{"last_ok", "lan_ips", "derp_port", "stun_port", "derp_cert", "last_path", "rtt_ms"} {
		if strings.Contains(string(data), absent) {
			t.Errorf("Device JSON has %s for a device that was never reached: %s", absent, data)
		}
	}
	d := device("alpha", "aa")
	d.LastOK, d.RTTMS, d.LANIPs, d.LastPath = t0, 12, []string{"192.168.1.5"}, PathTunnelLAN
	data, err = json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"last_ok":"2026-11-25T09:00:00Z"`, `"rtt_ms":12`, `"lan_ips":["192.168.1.5"]`, `"last_path":"tunnel-lan"`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("Device JSON lacks %s: %s", want, data)
		}
	}
}

func TestLoadOrGenerateKey(t *testing.T) {
	// The directory is created along with the key.
	path := filepath.Join(t.TempDir(), "keys", "id_ed25519")
	first, err := LoadOrGenerateKey(path)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	second, err := LoadOrGenerateKey(path)
	if err != nil {
		t.Fatalf("second load: %v", err)
	}
	if !bytes.Equal(first.PublicKey().Marshal(), second.PublicKey().Marshal()) {
		t.Error("the key changed between loads")
	}
	if got := ssh.FingerprintSHA256(first.PublicKey()); !strings.HasPrefix(got, "SHA256:") {
		t.Errorf("fingerprint = %q", got)
	}

	// The file is an OpenSSH private key that other tools read, and it is
	// private to its owner.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte("-----BEGIN OPENSSH PRIVATE KEY-----")) {
		t.Errorf("key file starts with %q", data[:min(len(data), 60)])
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		t.Fatalf("ParsePrivateKey: %v", err)
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), first.PublicKey().Marshal()) {
		t.Error("the file holds another key than the one returned")
	}
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		t.Errorf("key type = %s", signer.PublicKey().Type())
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("the directory holds %d entries, want just the key", len(entries))
	}
	if runtime.GOOS != "windows" {
		for _, p := range []string{path, filepath.Dir(path)} {
			info, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			want := os.FileMode(0o600)
			if p == filepath.Dir(path) {
				want = 0o700
			}
			if info.Mode().Perm() != want {
				t.Errorf("%s has mode %v, want %v", p, info.Mode().Perm(), want)
			}
		}
	}

	// A file that is there but is no key is an error, not a new key:
	// devices hold the public half of whatever it was.
	for _, content := range []string{"garbage", "-----BEGIN OPENSSH PRIVATE KEY-----\nshort\n"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := LoadOrGenerateKey(path); err == nil || s != nil {
			t.Errorf("LoadOrGenerateKey accepted %q", content)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != content {
			t.Errorf("a damaged key file was replaced: %q, %v", got, err)
		}
	}

	// With no path the key lives only in the process.
	a, err := LoadOrGenerateKey("")
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrGenerateKey("")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.PublicKey().Marshal(), b.PublicKey().Marshal()) {
		t.Error("two ephemeral keys are the same")
	}
}

func TestConcurrentUse(t *testing.T) {
	r := open(t)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			name := "device" + string(rune('a'+g))
			for i := 0; i < 50; i++ {
				if err := r.Put(device(name, strings.Repeat(string(rune('a'+g)), 40))); err != nil {
					t.Errorf("Put: %v", err)
					return
				}
				if err := r.Touch(name, Update{Path: PathLANDirect, RTT: time.Duration(i) * time.Millisecond, LANIP: "192.168.1." + string(rune('0'+i%10))}); err != nil && !errors.Is(err, ErrNotFound) {
					t.Errorf("Touch: %v", err)
					return
				}
				for _, d := range r.List() {
					if got, ok := r.Get(d.Name); ok {
						_, _ = r.ByID(got.ID)
					}
				}
				if i%10 == 9 {
					r.Remove(name) //nolint:errcheck
				}
			}
		}(g)
	}
	wg.Wait()
	if len(r.List()) != 0 {
		t.Errorf("%d devices are left, want none", len(r.List()))
	}
}
