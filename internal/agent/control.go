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
	"sync/atomic"
	"time"

	"github.com/tailscale/tailcat"

	"tailpaw/internal/audit"
	"tailpaw/internal/clients"
	"tailpaw/internal/pairing"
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
	MethodAgentLogs    = "agent.logs"
	// MethodAgentStop ends the agent; it answers first.
	MethodAgentStop = "agent.stop"
)

// MethodConfirmEnroll is the one method the agent calls on a caller: on the
// terminal that opened the pairing window, to confirm a key that asks to
// enroll. A caller that does not handle it is not asked.
const MethodConfirmEnroll = "agent.confirm_enroll"

// ControlFile is the control endpoint's name in the data directory.
const ControlFile = "control.json"

// ControlStatus is what agent.status returns.
type ControlStatus struct {
	Name    string                `json:"name"`
	DataDir string                `json:"data_dir"`
	SSHAddr string `json:"ssh_addr,omitempty"`
	// DiscoverAddr is where discovery probes are answered; empty when
	// discovery is off.
	DiscoverAddr string `json:"discover_addr,omitempty"`
	HostKey     string `json:"host_key"`
	Version string                `json:"version"`
	// PID is the agent's process, for whoever has to end it by hand.
	PID     int                   `json:"pid"`
	Device  protocol.DeviceInfo   `json:"device"`
	Clients []clients.Client      `json:"clients"`
	Pairing clients.PairingStatus `json:"pairing"`
}

// ControlPairRequest is the params of agent.pair.
type ControlPairRequest struct {
	Minutes int `json:"minutes"`
	// Yes enrolls every key that presents the code, without anyone
	// confirming keys on the device. Without it the caller stays
	// connected and answers MethodConfirmEnroll for each key.
	Yes bool `json:"yes"`
}

// ControlPairResult is what agent.pair returns. The code is what a client
// needs to enroll over the LAN; the pairing string, what it needs to
// reach the device through a relay.
type ControlPairResult struct {
	Code string `json:"code"`
	// CodeExpiresAt is when the code stops working. It works once.
	CodeExpiresAt time.Time `json:"code_expires_at"`
	// WindowUntil is when the pairing window closes.
	WindowUntil time.Time `json:"window_until"`
	// Pairing is the device's pairing string, to scan as a QR code or
	// paste into `tailpaw add`. It is a credential: whoever holds it can
	// reach the device through its relay. Empty while the device has no
	// relay to be reached through.
	Pairing string `json:"pairing,omitempty"`
}

// ControlConfirmRequest is the params of agent.confirm_enroll: a key that
// presented the pairing code and asks to be enrolled.
type ControlConfirmRequest struct {
	// Name is what the client asked to be called.
	Name string `json:"name"`
	// Fingerprint is the key's SHA-256 fingerprint, "SHA256:…". The
	// client prints the same one as "this computer's key"; matching the
	// two is what tells that the key is the one the person at the other
	// computer means to enroll, and not one sent along with the stolen code.
	Fingerprint string `json:"fingerprint"`
	// Remote is where the request came from.
	Remote string `json:"remote,omitempty"`
}

// ControlConfirmResult is what agent.confirm_enroll answers.
type ControlConfirmResult struct {
	Approved bool `json:"approved"`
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
	// All forgets every client, and the device's memory of having been
	// paired: the next key to arrive through a tunnel is enrolled, as on a
	// device's first day. It is for a device whose clients were all lost.
	All bool `json:"all"`
}

// ControlRevokeResult is what agent.revoke returns.
type ControlRevokeResult struct {
	Revoked bool            `json:"revoked"`
	Client  *clients.Client `json:"client,omitempty"`
}

// ControlLogsRequest is the params of agent.logs.
type ControlLogsRequest struct {
	// Lines is how many of the last lines to return; zero or less means 200.
	Lines int `json:"lines"`
}

// ControlLogsResult is what agent.logs returns.
type ControlLogsResult struct {
	Lines []string `json:"lines"`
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
			rpc.Handle(MethodAgentLogs, func(_ context.Context, raw json.RawMessage) (any, error) {
				var req ControlLogsRequest
				if err := protocol.DecodeParams(raw, &req); err != nil {
					return nil, err
				}
				lines := req.Lines
				if lines <= 0 {
					lines = 200
				}
				return ControlLogsResult{Lines: a.logs.tail(lines)}, nil
			})
			// opened is the approver this connection set, once it opened a
			// pairing window. Handlers run in their own goroutines, and
			// this is read after Serve returns.
			var opened atomic.Value
			rpc.Handle(MethodAgentPair, func(_ context.Context, raw json.RawMessage) (any, error) {
				var req ControlPairRequest
				if err := protocol.DecodeParams(raw, &req); err != nil {
					return nil, err
				}
				if req.Minutes < 1 || req.Minutes > 60 {
					return nil, protocol.NewError(protocol.CodeInvalidParams, "minutes must be between 1 and 60")
				}
				window := time.Duration(req.Minutes) * time.Minute
				code, codeExpires := a.clients.OpenPairing(window, min(5*time.Minute, window))
				var approver clients.EnrollApprover
				if req.Yes {
					approver = clients.ApproveAll{}
				} else {
					// The caller confirms each key, over this connection,
					// so the window needs the connection to stay.
					approver = &rpcApprover{conn: rpc, logf: a.logf}
				}
				a.clients.SetApprover(approver)
				opened.Store(approver)
				a.audit.Log(audit.Event{Type: "pairing", Outcome: "ok", Detail: fmt.Sprintf("window open for %d minutes by the device's user", req.Minutes)}) //nolint:errcheck
				return ControlPairResult{
					Code: code, CodeExpiresAt: codeExpires, WindowUntil: time.Now().Add(window),
					Pairing: a.pairingString(),
				}, nil
			})
			rpc.Handle(MethodAgentClients, func(context.Context, json.RawMessage) (any, error) {
				return ControlClientsResult{Clients: a.clients.List()}, nil
			})
			rpc.Handle(MethodAgentStop, func(context.Context, json.RawMessage) (any, error) {
				// The answer goes out on this connection; the agent ends
				// once it has.
				go a.Stop()
				return struct{}{}, nil
			})
			rpc.Handle(MethodAgentRevoke, func(_ context.Context, raw json.RawMessage) (any, error) {
				var req ControlRevokeRequest
				if err := protocol.DecodeParams(raw, &req); err != nil {
					return nil, err
				}
				return a.controlRevoke(req)
			})
			rpc.Serve(context.Background()) //nolint:errcheck // ends with the connection
			// The command line went away. A window whose keys it was to
			// confirm would let nobody in: it is closed with the terminal
			// that was to confirm them. One opened with --yes stands, and
			// keeps approving: that command returns at once, and the
			// window is meant to outlive it.
			if approver, ok := opened.Load().(clients.EnrollApprover); ok && !isAutoApprover(approver) {
				a.clients.ClearApprover(approver)
				a.clients.ClosePairing()
				a.audit.Log(audit.Event{Type: "pairing", Outcome: "ok", Detail: "window closed: the terminal that confirmed keys went away"}) //nolint:errcheck
			}
		}()
	}
}

// isAutoApprover reports whether a approves every key on the strength of
// the pairing code.
func isAutoApprover(a clients.EnrollApprover) bool {
	_, auto := a.(clients.ApproveAll)
	return auto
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

// rpcApprover confirms keys on the terminal that opened the pairing
// window: the one connected through conn, which handles
// MethodConfirmEnroll.
type rpcApprover struct {
	conn *protocol.Conn
	logf func(format string, args ...any)
}

// Approve asks the terminal and waits for its answer.
func (r *rpcApprover) Approve(ctx context.Context, req clients.EnrollRequest) bool {
	ctx, cancel := context.WithTimeout(ctx, enrollConfirmTimeout)
	defer cancel()
	var res ControlConfirmResult
	err := r.conn.Call(ctx, MethodConfirmEnroll, ControlConfirmRequest{Name: req.Name, Fingerprint: req.Fingerprint, Remote: req.Remote}, &res)
	if err != nil {
		r.logf("agent: asking the terminal about %s: %v", req.Fingerprint, err)
		return false
	}
	return res.Approved
}

// pairingString is the device's pairing string, empty while the device
// has no relay to be reached through.
func (a *Agent) pairingString() string {
	derp, stun := a.relayPorts()
	addr, ok := a.identity.PairingAddr(derp, stun)
	if !ok {
		return ""
	}
	lan := a.lanInfo()
	info := pairing.Info{
		Name: a.name, Addr: tailcat.Addr(addr), HostKey: a.HostKeyFingerprint(),
		SSHPort: lan.SSHPort, DERPPort: lan.DERPPort, STUNPort: lan.STUNPort, DERPCert: a.tunnelInfo().DERPCert,
	}
	if err := info.Validate(); err != nil {
		a.logf("agent %s: the device's pairing string does not validate: %v", a.name, err)
		return ""
	}
	return pairing.Encode(info)
}

// relayPorts are the embedded relay's ports, or 0 and 0 with no relay.
func (a *Agent) relayPorts() (derp, stun int) {
	st := a.tunnelStatus()
	return st.DERPPort, st.STUNPort
}

// controlStatus describes the agent for its command line.
func (a *Agent) controlStatus() ControlStatus {
	st := ControlStatus{
		Name: a.name, DataDir: a.cfg.DataDir, HostKey: a.HostKeyFingerprint(), Version: a.version(), PID: os.Getpid(),
		Device:  a.deviceInfo(sshserver.Access{}),
		Clients: a.clients.List(), Pairing: a.clients.PairingStatus(),
	}
	if addr := a.Addr(); addr != nil {
		st.SSHAddr = addr.String()
	}
	if addr := a.DiscoverAddr(); addr != nil {
		st.DiscoverAddr = addr.String()
	}
	if st.Clients == nil {
		st.Clients = []clients.Client{}
	}
	return st
}

// controlRevoke forgets a client, by name or by fingerprint.
func (a *Agent) controlRevoke(req ControlRevokeRequest) (any, error) {
	if req.All {
		before := a.clients.List()
		if err := a.clients.Reset(); err != nil {
			return nil, protocol.NewError(protocol.CodeInternalError, "%v", err)
		}
		for _, c := range before {
			a.audit.Log(audit.Event{Type: "enroll", Outcome: "revoked", Client: c.Name, Key: c.Fingerprint, Detail: "revoked with every other client by the device's user; the device starts over"}) //nolint:errcheck
		}
		a.audit.Log(audit.Event{Type: "enroll", Outcome: "ok", Detail: "pairing reset by the device's user: the next key through a tunnel is enrolled"}) //nolint:errcheck
		return ControlRevokeResult{Revoked: len(before) > 0}, nil
	}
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
