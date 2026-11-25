package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"tailpaw/internal/client"
)

// TestVerbose is -v: what the tool did to reach a device is said on stderr,
// and a --json result stays the only thing on stdout.
func TestVerbose(t *testing.T) {
	device := lanDevice(t)
	h := newHarness(t, device)
	h.pairLAN(device)
	device.Stop() // every route has something to say about it

	r := h.run("-v", "ping", "bench-01")
	if r.exit == 0 {
		t.Fatalf("the device is stopped: exit %d, stdout %q", r.exit, r.out)
	}
	if !strings.Contains(r.errOut, "lan-direct to 127.0.0.1") || !strings.Contains(r.errOut, "did not get through") {
		t.Errorf("-v ping, stderr = %q; want what each route came to", r.errOut)
	}
	// What is said of the routes is not the result: the result is the
	// error, and it does not name a route's address.
	if strings.Contains(r.out, "did not get through") || !strings.Contains(strings.ToLower(r.errOut), "cannot reach") {
		t.Errorf("-v ping: stdout %q, stderr %q; want the result apart from the routes", r.out, r.errOut)
	}
	// A tunnel route names no address: it is a credential.
	for _, line := range strings.Split(r.errOut, "\n") {
		if strings.Contains(line, "tunnel-") && strings.Contains(line, " to ") {
			t.Errorf("a tunnel route named its address: %q", line)
		}
	}

	// --json is one object, whatever is said of the routes.
	out := h.execute(context.Background(), []string{"--json", "-v"}, []string{"ping", "bench-01"})
	if out.e == nil || out.e.Code != client.ErrUnreachable {
		t.Errorf("--json -v ping = %+v", out.e)
	}
	var envelope map[string]any
	if err := json.Unmarshal([]byte(out.out), &envelope); err != nil || envelope["ok"] != false {
		t.Errorf("stdout is not the one JSON object: %v\n%s", err, out.out)
	}
	if !strings.Contains(out.errOut, "did not get through") {
		t.Errorf("--json -v says nothing of the routes: stderr %q", out.errOut)
	}

	// A device that answers: the line that says how it was reached.
	device2 := lanDevice(t)
	h2 := newHarness(t, device2)
	h2.pairLAN(device2)
	if r := h2.run("-v", "ping", "bench-01"); r.exit != 0 || !strings.Contains(r.errOut, "reached over lan-direct") {
		t.Errorf("-v ping to a device that answers: exit %d, stderr %q", r.exit, r.errOut)
	}

	// discover --json names its fields as every other JSON here does, and
	// gives a device once, with where it answered.
	var found []client.Heard
	h2.json("discover").into(t, &found)
	if len(found) == 0 || found[0].Device.ID == "" || len(found[0].Answers) == 0 || found[0].Answers[0].Source.String() == "" {
		t.Fatalf("discover --json = %+v", found)
	}
	raw := h2.json("discover").out
	for _, key := range []string{`"device":`, `"source":`, `"paired_as":`, `"answers":`} {
		if !strings.Contains(raw, key) {
			t.Errorf("discover --json has no %s in %s", key, raw[:min(len(raw), 300)])
		}
	}
}
