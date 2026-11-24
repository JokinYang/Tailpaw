package agent

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tailpaw/internal/audit"
	"tailpaw/internal/clients"
	"tailpaw/internal/protocol"
	"tailpaw/internal/sshserver"
)

// The agent's control channel is how its own command line talks to a
// running agent: `tailpaw agent pair` or `agent devices` connect to it
// over the loopback interface. The protocol is the same JSON-RPC as the
// tailpaw subsystem; the first line of the connection carries a token that
// only the agent's user can read, which is what tells the agent the caller
// may act as the device's owner.

// Control methods.
const (
	MethodAgentStatus  = "agent.status"
	MethodAgentPair    = "agent.pair"
	MethodAgentClients = "agent.clients"
	MethodAgentRevoke  = "agent.revoke"
)

// ControlFile is the control endpoint's name in the data directory.
const ControlFile = "control.json"

// ControlStatus is what agent.status returns.
type ControlStatus struct {
	Name    string                `json:"name"`
	DataDir string                `json:"data_dir"`
	SSHAddr string                `json:"ssh_addr,omitempty"`
	HostKey string                `json:"host_key"`
	Version string                `json:"version"`
	Device  protocol.DeviceInfo   `json:"device"`
	Clients []clients.Client      `json:"clients"`
	Pairing clients.PairingStatus `json:"pairing"`
}

// ControlPairRequest is the params of agent.pair.
type ControlPairRequest struct {
	Minutes int `json:"minutes"`
}

// ControlPairResult is what agent.pair returns. The code is what a client
// needs to enroll over the LAN.
type ControlPairResult struct {
	Code      string    `json:"code"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ControlClientsRequest is the params of agent.clients.
type ControlClientsRequest struct{}

// ControlClientsResult is what agent.clients returns.
type ControlClientsResult struct {
	Clients []clients.Client `json:"clients"`
}

// ControlRevokeRequest is the params of agent.revoke: the client's name or
// its key's fingerprint.
type ControlRevokeRequest struct {
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
}

// ControlRevokeResult is what agent.revoke returns.
type ControlRevokeResult struct {
	Revoked bool            `json:"revoked"`
	Client  *clients.Client `json:"client,omitempty"`
}

type controlInfo struct {
	Addr  string `json:"addr"`
	Token string `json:"token"`
}

// control is the running agent's control endpoint.
type control struct {
	ln    net.Listener
	token string
	path  string
}

// startControl listens on the loopback interface and records how to reach
// it in the data directory.
func (a *Agent) startControl() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("agent: control channel: %w", err)
	}
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		ln.Close()
		return err
	}
	c := &control{ln: ln, token: hex.EncodeToString(buf[:]), path: filepath.Join(a.cfg.DataDir, ControlFile)}
	info, _ := json.Marshal(controlInfo{Addr: ln.Addr().String(), Token: c.token})
	if err := os.WriteFile(c.path, info, 0o600); err != nil {
		ln.Close()
		return fmt.Errorf("agent: control channel file: %w", err)
	}
	a.ctrl = c
	go a.serveControl(c)
	return nil
}

// stopControl closes the control endpoint and removes its file.
func (a *Agent) stopControl() {
	if a.ctrl == nil {
		return
	}
	a.ctrl.ln.Close()      //nolint:errcheck
	os.Remove(a.ctrl.path) //nolint:errcheck
	a.ctrl = nil
}

func (a *Agent) serveControl(c *control) {
	for {
		conn, err := c.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			// The token line and the first request can arrive together, so
			// whatever is read past the token stays buffered for the
			// protocol to pick up.
			in := bufio.NewReader(conn)
			if !a.controlAuth(in, conn, c.token) {
				return
			}
			rpc := protocol.NewConn(struct {
				io.Reader
				io.Writer
				io.Closer
			}{in, conn, conn}, protocol.WithLogf(a.logf))
			rpc.Handle(MethodAgentStatus, func(context.Context, json.RawMessage) (any, error) {
				return a.controlStatus(), nil
			})
			rpc.Handle(MethodAgentPair, func(_ context.Context, raw json.RawMessage) (any, error) {
				var req ControlPairRequest
				if err := protocol.DecodeParams(raw, &req); err != nil {
					return nil, err
				}
				if req.Minutes < 1 || req.Minutes > 60 {
					return nil, protocol.NewError(protocol.CodeInvalidParams, "minutes must be between 1 and 60")
				}
				window := time.Duration(req.Minutes) * time.Minute
				code, expires := a.clients.OpenPairing(window, min(5*time.Minute, window))
				a.audit.Log(audit.Event{Type: "pairing", Outcome: "ok", Detail: fmt.Sprintf("window open for %d minutes by the device's user", req.Minutes)}) //nolint:errcheck
				return ControlPairResult{Code: code, ExpiresAt: expires}, nil
			})
			rpc.Handle(MethodAgentClients, func(context.Context, json.RawMessage) (any, error) {
				return ControlClientsResult{Clients: a.clients.List()}, nil
			})
			rpc.Handle(MethodAgentRevoke, func(_ context.Context, raw json.RawMessage) (any, error) {
				var req ControlRevokeRequest
				if err := protocol.DecodeParams(raw, &req); err != nil {
					return nil, err
				}
				return a.controlRevoke(req)
			})
			rpc.Serve(context.Background()) //nolint:errcheck // ends with the connection
		}()
	}
}

// controlAuth reads the token line from in and checks it, in constant time.
func (a *Agent) controlAuth(in *bufio.Reader, conn net.Conn, token string) bool {
	conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
	line, err := in.ReadString('\n')
	conn.SetDeadline(time.Time{}) //nolint:errcheck
	if err != nil && line == "" {
		return false
	}
	got := strings.TrimSpace(line)
	if len(got) != len(token) || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
		a.logf("agent %s: a control connection with a wrong token was refused", a.name)
		return false
	}
	return true
}

// controlStatus describes the agent for its command line.
func (a *Agent) controlStatus() ControlStatus {
	st := ControlStatus{
		Name: a.name, DataDir: a.cfg.DataDir, HostKey: a.HostKeyFingerprint(), Version: a.version(),
		Device:  a.deviceInfo(sshserver.Access{}),
		Clients: a.clients.List(), Pairing: a.clients.PairingStatus(),
	}
	if addr := a.Addr(); addr != nil {
		st.SSHAddr = addr.String()
	}
	if st.Clients == nil {
		st.Clients = []clients.Client{}
	}
	return st
}

// controlRevoke forgets a client, by name or by fingerprint.
func (a *Agent) controlRevoke(req ControlRevokeRequest) (any, error) {
	var fp string
	switch {
	case req.Fingerprint != "":
		if _, ok := a.clients.ByFingerprint(req.Fingerprint); !ok {
			return nil, protocol.NewError(protocol.CodeTaskNotFound, "no client with fingerprint %q", req.Fingerprint)
		}
		fp = req.Fingerprint
	case req.Name != "":
		found := false
		for _, c := range a.clients.List() {
			if c.Name == req.Name {
				fp, found = c.Fingerprint, true
				break
			}
		}
		if !found {
			return nil, protocol.NewError(protocol.CodeTaskNotFound, "no client named %q", req.Name)
		}
	default:
		return nil, protocol.NewError(protocol.CodeInvalidParams, "give the client's name or fingerprint")
	}
	c, ok, err := a.clients.Remove(fp)
	if err != nil {
		return nil, protocol.NewError(protocol.CodeInternalError, "%v", err)
	}
	if ok {
		a.audit.Log(audit.Event{Type: "enroll", Outcome: "revoked", Client: c.Name, Key: c.Fingerprint, Detail: "revoked by the device's user"}) //nolint:errcheck
	}
	return ControlRevokeResult{Revoked: ok, Client: &c}, nil
}

// DialControl connects to the agent whose data directory is dir and
// authenticates with its token.
func DialControl(dir string) (*protocol.Conn, error) {
	data, err := os.ReadFile(filepath.Join(dir, ControlFile))
	if err != nil {
		return nil, fmt.Errorf("agent: is the agent running? reading %s: %w", ControlFile, err)
	}
	var info controlInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return nil, fmt.Errorf("agent: parsing %s: %w", ControlFile, err)
	}
	conn, err := net.DialTimeout("tcp", info.Addr, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("agent: is the agent running? %w", err)
	}
	if _, err := io.WriteString(conn, info.Token+"\n"); err != nil {
		conn.Close()
		return nil, err
	}
	return protocol.NewConn(conn), nil
}
