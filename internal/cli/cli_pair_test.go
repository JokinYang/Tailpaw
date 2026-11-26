package cli

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"tailpaw/internal/discover"
)

// TestPairOverLANWithSeveralAddresses is `tailpaw add --lan` with a device
// that answered a probe from several of its addresses, which is what a
// device with several network connections does. The answers were taken for
// several devices, and the command asked for a --device though only one was
// there and it was the one named.
func TestPairOverLANWithSeveralAddresses(t *testing.T) {
	device := lanDevice(t)
	h := newHarness(t, device)
	// What the prober finds, and then once more for every answer, from an
	// address nothing answers on and faster: the shape of what a device
	// with several network connections gives.
	h.probe = func(ctx context.Context, fp [32]byte, hints []string) ([]discover.Result, error) {
		p := &discover.Prober{Port: h.discoverPort, Timeout: 2 * time.Second, Hints: hints, Interfaces: discover.LoopbackOnly}
		found, err := p.Probe(ctx, fp)
		if err != nil {
			return nil, err
		}
		out := make([]discover.Result, 0, 2*len(found))
		for _, r := range found {
			dead := r
			dead.Source = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), r.Source.Port())
			out = append(out, dead, r)
		}
		return out, nil
	}

	var opened struct {
		Code string `json:"code"`
	}
	h.json("agent", "pair", "--yes", "--data-dir", device.DataDir).into(t, &opened)
	var paired reach
	h.json("add", "--lan", "--device", "bench-01", "--code", opened.Code, "--name", "laptop").into(t, &paired)
	if !paired.Reachable || paired.Route != "lan-direct" || paired.Name != "bench-01" {
		t.Fatalf("add --lan with a device heard at two addresses = %+v", paired)
	}
	// For a person, discover gives one line for the device, with both.
	if r := h.run("discover"); r.exit != 0 || strings.Count(r.out, "bench-01") != 1 ||
		!strings.Contains(r.out, "127.0.0.2") || !strings.Contains(r.out, "127.0.0.1") {
		t.Errorf("discover: exit %d, stdout %q", r.exit, r.out)
	}

	// And the same for a person pairing, from the start: the line says
	// where the device was paired, and where else it answered.
	device.ResetPairing()
	other := newHarness(t, device)
	other.probe = h.probe
	h.json("agent", "pair", "--yes", "--data-dir", device.DataDir).into(t, &opened)
	if r := other.run("add", "--lan", "--code", opened.Code); r.exit != 0 || !strings.Contains(r.out, `Device "bench-01" at 127.0.0.1 (also at 127.0.0.2)`) {
		t.Errorf("add --lan, for a person: exit %d, stdout %q, stderr %q", r.exit, r.out, r.errOut)
	}

	// Asked for the code, a person is told which device it is for first.
	// The question came with nothing said about which, and the device was
	// named only once paired: the line says where it was heard, fastest
	// first, and is not said again.
	device.ResetPairing()
	person := newHarness(t, device)
	person.probe = h.probe
	person.terminal = true
	h.json("agent", "pair", "--yes", "--data-dir", device.DataDir).into(t, &opened)
	person.input = opened.Code + "\n"
	r := person.run("add", "--lan")
	if r.exit != 0 {
		t.Fatalf("add --lan, asked for the code: exit %d, stdout %q, stderr %q", r.exit, r.out, r.errOut)
	}
	at := 0
	for _, part := range []string{"This computer's key", `Device "bench-01" at 127.0.0.2 (also at 127.0.0.1)`, "Pairing code (shown by", `Paired "bench-01"`} {
		i := strings.Index(r.out[at:], part)
		if i < 0 {
			t.Errorf("add --lan, asked for the code: stdout %q has no %q after what came before", r.out, part)
			break
		}
		at += i + len(part)
	}
	if strings.Count(r.out, `Device "bench-01"`) != 1 {
		t.Errorf("add --lan, asked for the code, names the device twice: %q", r.out)
	}
}

// TestAddLANWithATakenName: `tailpaw add --lan --name laptop` from a second
// computer, on a device that has a client called laptop already. A device
// gives a name to one key, so this one is enrolled as laptop-2: the pairing
// goes through all the same, and the person is told what the device calls
// this computer, since that is how the device lists it. (Before, the pairing
// ended as auth_failed after a successful enrollment.)
func TestAddLANWithATakenName(t *testing.T) {
	device := lanDevice(t)
	var opened struct {
		Code string `json:"code"`
	}
	var paired reach

	first := newHarness(t, device)
	first.json("agent", "pair", "--yes", "--data-dir", device.DataDir).into(t, &opened)
	first.json("add", "--lan", "--device", "bench-01", "--code", opened.Code, "--name", "laptop").into(t, &paired)
	if !paired.Reachable || paired.PairedAs != "laptop" {
		t.Fatalf("the first pairing = %+v", paired)
	}
	if r := first.run("add", "--lan", "--device", "bench-01", "--code", "000000", "--name", "laptop"); r.exit == 0 || strings.Contains(r.out, "calls this computer") {
		t.Errorf("nothing is said of a name for the one asked for: exit %d, stdout %q", r.exit, r.out)
	}

	// Another computer: another key, and the same name.
	second := newHarness(t, device)
	second.json("agent", "pair", "--yes", "--data-dir", device.DataDir).into(t, &opened)
	paired = reach{}
	second.json("add", "--lan", "--device", "bench-01", "--code", opened.Code, "--name", "laptop").into(t, &paired)
	if !paired.Reachable || paired.Route != "lan-direct" || paired.PairedAs != "laptop-2" {
		t.Fatalf("pairing with the name taken = %+v", paired)
	}

	// For a person, the same, said.
	third := newHarness(t, device)
	third.json("agent", "pair", "--yes", "--data-dir", device.DataDir).into(t, &opened)
	r := third.run("add", "--lan", "--device", "bench-01", "--code", opened.Code, "--name", "laptop")
	if r.exit != 0 || !strings.Contains(r.out, `Paired "bench-01". It answers over lan-direct`) ||
		!strings.Contains(r.out, `The device calls this computer "laptop-3", since it already has a client called "laptop".`) {
		t.Errorf("add --lan with the name taken, for a person: exit %d, stdout %q, stderr %q", r.exit, r.out, r.errOut)
	}
}
