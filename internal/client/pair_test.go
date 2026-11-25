package client_test

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"tailpaw/internal/client"
	"tailpaw/internal/discover"
	"tailpaw/internal/protocol"
	"tailpaw/internal/testutil"
)

// TestHeardPerDevice is a device that answered a probe from several of its
// addresses: one device, with all of them, the fastest first.
func TestHeardPerDevice(t *testing.T) {
	answer := func(device, ip string, rtt time.Duration, pairedAs string) client.Discovered {
		return client.Discovered{
			Result: discover.Result{
				Device: discover.Device{ID: device, Name: strings.ToUpper(device)},
				Source: netip.MustParseAddrPort(ip + ":47474"), RTT: rtt,
			},
			PairedAs: pairedAs,
		}
	}
	found := []client.Discovered{
		answer("b", "10.0.0.12", 2*time.Millisecond, ""),
		answer("a", "10.0.0.1", 9*time.Millisecond, "laptop"),
		answer("b", "10.0.0.11", 1*time.Millisecond, ""),
		answer("a", "10.0.1.1", 4*time.Millisecond, "laptop"),
		answer("b", "10.0.0.12", 7*time.Millisecond, ""), // the same address again
	}
	heard := client.HeardPerDevice(found)
	if len(heard) != 2 || heard[0].Device.ID != "b" || heard[1].Device.ID != "a" || heard[0].Device.Name != "B" {
		t.Fatalf("devices = %+v", heard)
	}
	b, a := heard[0], heard[1]
	if strings.Join(hosts(b.Answers), ",") != "10.0.0.11,10.0.0.12" || b.PairedAs != "" {
		t.Errorf("device b = %+v, want its answers fastest first and not paired", b)
	}
	if strings.Join(hosts(a.Answers), ",") != "10.0.1.1,10.0.0.1" || a.PairedAs != "laptop" {
		t.Errorf("device a = %+v, want its answers fastest first and paired as laptop", a)
	}
}

// TestHeardAsJSON is what `tailpaw discover --json` gives for a device with
// several addresses: the device once, and each place it answered from. One
// entry per answer, as it was, a device looked like as many devices as it
// had connections.
func TestHeardAsJSON(t *testing.T) {
	answer := func(device, ip string, rtt time.Duration, via string) client.Discovered {
		return client.Discovered{
			Result: discover.Result{
				Device: discover.Device{ID: device, Name: device, OS: "linux"},
				Source: netip.MustParseAddrPort(ip + ":47474"), RTT: rtt, Via: via,
			},
		}
	}
	heard := client.HeardPerDevice([]client.Discovered{
		answer("dev", "10.0.0.12", 2*time.Millisecond, "broadcast"),
		answer("dev", "10.0.0.11", 1*time.Millisecond, "unicast"),
	})
	data, err := json.Marshal(heard)
	if err != nil {
		t.Fatal(err)
	}
	var out []struct {
		Device struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"device"`
		Answers []map[string]any `json:"answers"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("%s: %v", data, err)
	}
	if len(out) != 1 || out[0].Device.ID != "dev" || len(out[0].Answers) != 2 {
		t.Fatalf("one device with two addresses = %s", data)
	}
	for i, want := range []string{"10.0.0.11", "10.0.0.12"} {
		if got := out[0].Answers[i]; got["source"] != want+":47474" || len(got) != 3 {
			t.Errorf("answer %d = %v, want %s with how it was reached and how long it took, and nothing of the device", i, got, want)
		}
	}

	// It reads back the same.
	var back []client.Heard
	if err := json.Unmarshal(data, &back); err != nil || len(back) != 1 || back[0].Device.ID != "dev" || strings.Join(hosts(back[0].Answers), ",") != "10.0.0.11,10.0.0.12" {
		t.Errorf("read back = %+v, %v", back, err)
	}
	// And no device at all is an empty list.
	if data, _ := json.Marshal([]client.Heard{}); string(data) != "[]" {
		t.Errorf("no device as JSON = %s", data)
	}
}

func hosts(answers []client.Discovered) []string {
	out := make([]string, len(answers))
	for i, a := range answers {
		out[i] = a.Source.Addr().String()
	}
	return out
}

// TestPairLANAtIsOneDevice is `tailpaw add --lan` with a device that
// answered from several of its addresses. The one that came back fastest is
// tried first; when nothing answers there, the next one is, and it is the
// device's own refusal alone that ends the trying: a wrong code is charged
// once, whatever number of addresses the device has.
func TestPairLANAtIsOneDevice(t *testing.T) {
	device := testutil.StartDevice(t, testutil.Options{Name: "bench-01", SSH: true, Discovery: true})
	c := testutil.NewClient(t, device)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// The device is found while it is accepting pairings, as `tailpaw add
	// --lan` finds it.
	code, _ := device.OpenPairing(true)
	found := testutil.Find(t, c, device)
	// The same device as it answered from an address nothing listens on:
	// 127.0.0.2, where a listener on 127.0.0.1 is not.
	dead := found
	dead.Source = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), found.Source.Port())
	dead.RTT = time.Microsecond
	live := found
	live.RTT = 10 * time.Millisecond

	d, err := c.PairLANAt(ctx, []client.Discovered{dead, live}, code, "laptop")
	if err != nil {
		t.Fatalf("pairing with the device heard at two addresses: %v", err)
	}
	if d.Name != "bench-01" || d.LANIPs[0] != found.Source.Addr().String() {
		t.Errorf("paired %+v, want it recorded at the address that answered", d)
	}
	if len(device.Clients()) != 1 {
		t.Errorf("the device enrolled %+v", device.Clients())
	}

	// A refusal is not tried again elsewhere.
	code, _ = device.OpenPairing(true)
	if _, err := c.PairLANAt(ctx, []client.Discovered{dead, live}, "000000", "again"); client.AsError(err).Code != client.ErrAuthFailed {
		t.Fatalf("a wrong code: %v", err)
	}
	audit, err := os.ReadFile(filepath.Join(device.DataDir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(audit), "pairing code: wrong or expired"); n != 1 {
		t.Errorf("the wrong code was charged %d times, want once", n)
	}
	// And an empty set of answers is nothing to pair with.
	if _, err := c.PairLANAt(ctx, nil, code, "x"); client.AsError(err).Code != client.ErrPairingRequired {
		t.Errorf("no answers: %v", err)
	}
	_ = protocol.PingRequest{}
}

// TestPairLANAtGoesOnWhenAnotherDeviceAnswers is the fastest of a device's
// addresses being one that another device answers on. That is what a
// proxy's address taken for the device's comes to, with this machine's
// own agent listening on the same port there: whoever answered showed by
// its host key that it is not the device that was heard, and the device's
// own address is still among the rest. It used to end the pairing with
// word of a device answering in the other's place.
func TestPairLANAtGoesOnWhenAnotherDeviceAnswers(t *testing.T) {
	device := testutil.StartDevice(t, testutil.Options{Name: "bench-01", SSH: true, Discovery: true})
	other := testutil.StartDevice(t, testutil.Options{Name: "bench-02", SSH: true}) // it is only to answer somewhere else
	c := testutil.NewClient(t, device)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	code, _ := device.OpenPairing(true)
	found := testutil.Find(t, c, device)
	// The device's announce, at the other device's SSH port.
	_, port, _ := net.SplitHostPort(other.SSHAddr())
	otherPort, _ := strconv.Atoi(port)
	if otherPort == 0 || otherPort == found.Device.SSH {
		t.Fatalf("the other device serves SSH on %q, where the device itself is on %d: the test needs two ports", other.SSHAddr(), found.Device.SSH)
	}
	wrong := found
	wrong.Device.SSH, wrong.RTT = otherPort, time.Microsecond
	live := found
	live.RTT = 10 * time.Millisecond

	d, err := c.PairLANAt(ctx, []client.Discovered{wrong, live}, code, "laptop")
	if err != nil {
		t.Fatalf("pairing with the device whose fastest address is another device's: %v", err)
	}
	if d.Name != "bench-01" {
		t.Errorf("paired %+v, want bench-01", d)
	}
	if len(device.Clients()) != 1 || len(other.Clients()) != 0 {
		t.Errorf("enrolled: the device %+v, the other %+v; want one client on the device and none on the other", device.Clients(), other.Clients())
	}

	// When every address answers with a host key of its own, that is what
	// comes back: nothing was paired, and it is not for trying again.
	code, _ = device.OpenPairing(true)
	if _, err := c.PairLANAt(ctx, []client.Discovered{wrong}, code, "again"); client.AsError(err).Code != client.ErrHostKeyMismatch {
		t.Errorf("only an address another device answers on: %v, want %v", err, client.ErrHostKeyMismatch)
	}
	if len(device.Clients()) != 1 {
		t.Errorf("a wrong address paired something: %+v", device.Clients())
	}
}
