package agent

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tailpaw/internal/protocol"
)

type controlEndpoint struct {
	Addr  string `json:"addr"`
	Token string `json:"token"`
}

// TestControlChannel drives a running agent the way its command line does.
func TestControlChannel(t *testing.T) {
	dir := t.TempDir()
	a := startAgent(t, func(c *Config) { c.DataDir = dir })
	endpoint := readEndpoint(t, dir)

	// A caller with the wrong token is cut off before it can ask anything.
	conn, err := net.DialTimeout("tcp", endpoint.Addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "not-the-token\n{"+`"jsonrpc":"2.0","id":1,"method":"agent.status"}`+"\n") //nolint:errcheck
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))                                          //nolint:errcheck
	if _, err := conn.Read(make([]byte, 64)); err == nil {
		t.Error("a connection with a wrong token was served")
	}

	pc, err := DialControl(dir)
	if err != nil {
		t.Fatalf("DialControl: %v", err)
	}
	defer pc.Close()

	status := rpc[protocol.PingRequest, ControlStatus](t, pc, MethodAgentStatus, protocol.PingRequest{})
	if status.Name != "bench-01" || status.DataDir != dir || status.HostKey != a.HostKeyFingerprint() {
		t.Errorf("status = %+v", status)
	}
	if status.SSHAddr == "" || status.Device.LAN.SSHPort != a.sshPort() || status.Device.LAN.LANMode != protocol.LANModeDirect {
		t.Errorf("status reachability = %+v", status.Device.LAN)
	}
	if status.Clients == nil || len(status.Clients) != 0 {
		t.Errorf("status clients = %+v; want an empty list, not null", status.Clients)
	}

	pair := rpc[ControlPairRequest, ControlPairResult](t, pc, MethodAgentPair, ControlPairRequest{Minutes: 1})
	if len(pair.Code) != 6 || !a.clients.PairingWindowOpen() {
		t.Errorf("pair = %+v", pair)
	}
	if got := code(t, pc, MethodAgentPair, ControlPairRequest{Minutes: 99}); got != protocol.CodeInvalidParams {
		t.Errorf("pairing for 99 minutes: code %d", got)
	}

	enroll(t, a, "laptop")
	devices := rpc[ControlClientsRequest, ControlClientsResult](t, pc, MethodAgentClients, ControlClientsRequest{})
	if len(devices.Clients) != 1 || devices.Clients[0].Name != "laptop" {
		t.Errorf("devices = %+v", devices)
	}
	revoked := rpc[ControlRevokeRequest, ControlRevokeResult](t, pc, MethodAgentRevoke, ControlRevokeRequest{Name: "laptop"})
	if !revoked.Revoked || revoked.Client == nil || a.clients.Count() != 0 {
		t.Errorf("revoke = %+v, %d clients left", revoked, a.clients.Count())
	}
	if got := code(t, pc, MethodAgentRevoke, ControlRevokeRequest{Name: "ghost"}); got != protocol.CodeTaskNotFound {
		t.Errorf("revoking an unknown client: code %d", got)
	}
	if got := code(t, pc, MethodAgentRevoke, ControlRevokeRequest{}); got != protocol.CodeInvalidParams {
		t.Errorf("revoking nobody in particular: code %d", got)
	}
}

// TestControlFileDescribesTheRunningAgentOnly checks that the endpoint file
// exists while the agent runs and goes away when it stops.
func TestControlFileDescribesTheRunningAgentOnly(t *testing.T) {
	dir := t.TempDir()
	startAgent(t, func(c *Config) { c.DataDir = dir })
	path := filepath.Join(dir, ControlFile)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("no %s while the agent runs: %v", ControlFile, err)
	}
	if _, err := DialControl(filepath.Join(dir, "nowhere")); err == nil {
		t.Error("DialControl succeeded without an endpoint file")
	}
	a, _ := New(Config{DataDir: dir, Name: "x", SSHPort: -1})
	defer a.Close()
	if err := a.startControl(); err != nil {
		t.Fatal(err)
	}
	a.stopControl()
	if _, err := os.Stat(path); err == nil {
		t.Errorf("%s outlived the agent", ControlFile)
	}
}

func readEndpoint(t *testing.T, dir string) controlEndpoint {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, ControlFile))
	if err != nil {
		t.Fatalf("reading the endpoint file: %v", err)
	}
	var ep controlEndpoint
	if err := json.Unmarshal(data, &ep); err != nil || ep.Addr == "" || len(ep.Token) != 64 {
		t.Fatalf("endpoint file = %s (%v)", data, err)
	}
	return ep
}
