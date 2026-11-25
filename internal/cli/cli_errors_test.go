package cli

import (
	"strings"
	"testing"
	"time"

	"tailpaw/internal/client"
	"tailpaw/internal/testutil"
)

// TestErrorsAreStable is what a program, or an AI agent, relies on: the
// code in a failure, and the hint with it.
func TestErrorsAreStable(t *testing.T) {
	device := lanDevice(t)
	h := newHarness(t, device)
	h.pairLAN(device)

	// For a person, the reason is on stderr and nothing is on stdout.
	if r := h.run("exec", "ghost", "--", "echo hi"); r.exit != 1 || r.out != "" || !strings.Contains(r.errOut, "ghost") {
		t.Errorf("an unknown device, for a person: exit %d, stdout %q, stderr %q", r.exit, r.out, r.errOut)
	}
	// For a program, the code is.
	e := h.json("exec", "ghost", "--", "echo hi").fails(t, client.ErrDeviceNotFound)
	if e.Hint == "" || e.Retryable {
		t.Errorf("an unknown device's error = %+v", e)
	}
	h.json("--path", "nonsense", "devices").fails(t, client.ErrInvalid)
	h.json("exec").fails(t, client.ErrInvalid)
	h.json("exec", "bench-01").fails(t, client.ErrInvalid)
	h.json("exec", "--env", "BROKEN", "bench-01", "--", "echo hi").fails(t, client.ErrInvalid)
	h.json("exec", "--encoding", "latin1", "bench-01", "--", "echo hi").fails(t, client.ErrInvalid)
	// `--wait 0` is no waiting: a command that will not finish comes back
	// at once, handed off, as wait_s: 0 answers at once for the MCP
	// tools. It used to be the default ten seconds. A negative wait, the
	// old way to ask for that, is a mistake now.
	h.json("exec", "--wait", "-1", "bench-01", "--", "echo hi").fails(t, client.ErrInvalid)
	var handed client.ExecResult
	h.json("exec", "--wait", "0", "bench-01", "--", slow.text).into(t, &handed)
	if !handed.Handoff || handed.TaskID == "" || handed.Task.Status != "running" || strings.Contains(handed.Stdout.Text, "end") {
		t.Errorf("exec --wait 0 = %+v, want the command handed off at once", handed)
	}
	h.json("forward", "bench-01", "eighty").fails(t, client.ErrInvalid)
	h.json("output", "bench-01").fails(t, client.ErrInvalid)

	// Nothing of the device is left in a message: the relay addresses are
	// credentials.
	pairing := device.PairingString()

	// A device that is gone is unreachable, retryable, and the hint says
	// what to do. A key the device does not know looks the same from
	// outside, so the hint names that too.
	device.Stop()
	started := time.Now()
	e = h.json("exec", "bench-01", "--", "echo hi").fails(t, client.ErrUnreachable)
	if !e.Retryable || !strings.Contains(e.Hint, "agent pair") {
		t.Errorf("an unreachable device's error = %+v", e)
	}
	// Its relay is not there either, which is seen at once rather than
	// waited for through the tunnel's budget.
	if took := time.Since(started); took > 7*time.Second {
		t.Errorf("finding the device unreachable took %v", took)
	}
	if attempts, ok := e.Detail.([]any); !ok || len(attempts) == 0 {
		t.Errorf("the error does not say what the routes came to: %+v", e.Detail)
	}
	seen := map[string]bool{}
	for _, a := range e.Detail.([]any) {
		attempt := a.(map[string]any)
		seen[attempt["path"].(string)] = true
		if attempt["path"] != "lan-direct" && attempt["address"] != "" {
			t.Errorf("a tunnel route's attempt says where it went: %+v", attempt)
		}
	}
	if !seen["lan-direct"] || !seen["tunnel-lan"] {
		t.Errorf("the routes tried: %v", seen)
	}
	if r := h.run("info", "bench-01"); r.exit != 1 || !strings.Contains(strings.ToLower(r.errOut), "cannot reach") || !strings.Contains(r.errOut, "agent pair") {
		t.Errorf("info on an unreachable device: exit %d, stderr %q", r.exit, r.errOut)
	}
	if len(pairing) > 70 && strings.Contains(h.json("ping", "bench-01").out, pairing[10:60]) {
		t.Error("an error carries part of the pairing string")
	}
}

// TestRevokedKeyIsRefused is a key the device no longer knows: refused at
// once, over the LAN as through the relays, and not let in again while
// no pairing window is open. It is paired with its pairing string here,
// so that no window is open to begin with.
func TestRevokedKeyIsRefused(t *testing.T) {
	device := testutil.StartDevice(t, testutil.Options{Name: "bench-01", SSH: true, Relay: true, WANRelay: true, Discovery: true})
	h := newHarness(t, device)
	var added reach
	h.json("add", device.PairingString()).into(t, &added)
	if !added.Reachable || added.Route != "tunnel-wan" {
		t.Fatalf("add with the pairing string = %+v", added)
	}
	// With no LAN address known, the device is found on its LAN by the
	// next command's probe; make that happen now, so that the refusal
	// below is raced over every route.
	h.json("discover").into(t, &[]client.Discovered{})

	var revoked struct {
		Revoked bool `json:"revoked"`
	}
	h.json("agent", "revoke", "--data-dir", device.DataDir, h.localName()).into(t, &revoked)
	if !revoked.Revoked {
		t.Fatalf("revoke = %+v", revoked)
	}
	started := time.Now()
	e := h.json("exec", "bench-01", "--", "echo hi").fails(t, client.ErrAuthFailed)
	if e.Retryable || !strings.Contains(e.Hint, "agent pair") {
		t.Errorf("a refused key = %+v", e)
	}
	// The device answered from the LAN in a moment. The relays need not
	// run out their budgets for the same answer.
	if took := time.Since(started); took > 6*time.Second {
		t.Errorf("a refusal took %v", took)
	}
	// A client that is not there is not revoked, and that is said: an
	// agent that revokes the wrong name should not be told it worked.
	h.json("agent", "revoke", "--data-dir", device.DataDir, "ghost").fails(t, client.ErrRemote)
	h.json("agent", "revoke", "--data-dir", device.DataDir, h.localName()).fails(t, client.ErrRemote) // it is gone already

	// Starting over is the device's own decision, and then the key is
	// let in again through a relay, as on a first day.
	h.json("agent", "revoke", "--all", "--data-dir", device.DataDir).into(t, &struct{}{})
	var ping pingResult
	h.json("--path", "tunnel-wan", "ping", "bench-01").into(t, &ping)
	if ping.Route != "tunnel-wan" {
		t.Errorf("after the reset: %+v", ping)
	}
}

// TestPairingNeedsTheDevice is a device that is there but not accepting
// pairings, and one that is not there at all.
func TestPairingNeedsTheDevice(t *testing.T) {
	device := lanDevice(t)
	h := newHarness(t, device)
	e := h.json("add", "--lan").fails(t, client.ErrPairingRequired)
	if !strings.Contains(e.Message, "bench-01") || !strings.Contains(e.Hint, "agent pair") {
		t.Errorf("no device accepting pairings = %+v", e)
	}
	h.json("add", "--lan", "--device", "elsewhere").fails(t, client.ErrPairingRequired) // it is there, but not accepting
	device.Stop()
	h.json("add", "--lan").fails(t, client.ErrUnreachable)
}
