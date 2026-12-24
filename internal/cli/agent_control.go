package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"tailpaw/internal/agent"
	"tailpaw/internal/agentinstall"
	"tailpaw/internal/client"
	"tailpaw/internal/clients"
	"tailpaw/internal/protocol"
	"tailpaw/internal/qr"
)

// The commands that talk to a running agent over its control channel.
// Each takes --data-dir, since the endpoint is in the data directory.

// dataDirFlag is the --data-dir flag of the commands that talk to a
// running agent. Declare it before the command, register it after.
type dataDirFlag struct{ value string }

func (f *dataDirFlag) register(cmd *cobra.Command, st *state) {
	cmd.Flags().StringVar(&f.value, "data-dir", "", "where the agent keeps its data (default "+st.opts.agentDir()+")")
}

func newAgentPairCmd(st *state) *cobra.Command {
	var (
		dir     dataDirFlag
		minutes int
		yes     bool
	)
	cmd := &cobra.Command{
		Use:   "pair",
		Short: "Let another client pair with this device",
		Long: "Open a pairing window and show what a client needs to pair with this device:\n\n" +
			"  - the pairing string, as a QR code and as text, for a client anywhere. Scan it\n" +
			"    with `tailpaw add`, or paste the string into it. It is a credential.\n" +
			"  - a pairing code, for a client on this LAN: there, `tailpaw add --lan`.\n\n" +
			"Each key that asks to pair with the code is shown here first, by its\n" +
			"fingerprint. The client prints the same one; approve the key only when the\n" +
			"two match. This command stays until the window closes or you press Ctrl-C,\n" +
			"which closes it.\n\n" +
			"With --yes no key is shown, and every key with the code is enrolled: for a\n" +
			"device with nobody at its console, and at your own risk.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !yes && !st.interactive() {
				return failCmd(st, usageErr("there is nobody here to approve keys, since standard input is not a terminal; pass --yes to enroll every key with the code without approval"))
			}
			conn, done, err := st.control(dir.value)
			if err != nil {
				return failCmd(st, err)
			}
			defer done()
			if !yes {
				console := st.newPairingConsole()
				console.answerOn(conn)
				defer console.close()
			}
			res, err := call[agent.ControlPairRequest, agent.ControlPairResult](cmd.Context(), conn, agent.MethodAgentPair, agent.ControlPairRequest{Minutes: minutes, Yes: yes})
			if err != nil {
				return failCmd(st, err)
			}
			if st.json {
				return failCmd(st, st.emit(map[string]any{
					"code": res.Code, "code_expires_at": res.CodeExpiresAt, "window_until": res.WindowUntil,
					"pairing_string": res.Pairing, "approved_automatically": yes,
				}, nil))
			}
			out := st.opts.stdout()
			fmt.Fprintf(out, "Pairing is open for %s.\n", time.Until(res.WindowUntil).Round(time.Second))
			if res.Pairing == "" {
				fmt.Fprintln(out, "\nThis device has no relay address yet, so it can be paired on its LAN only: it has")
				fmt.Fprintln(out, "not reached the internet since its first start, or it serves no relay.")
			} else {
				fmt.Fprintln(out, "\nTo pair from anywhere, scan this with `tailpaw add`, or paste the string under it.")
				fmt.Fprintln(out, "The string is a credential: whoever holds it can reach this device.")
				fmt.Fprintln(out)
				code, err := qr.Terminal(res.Pairing)
				if err != nil {
					fmt.Fprintf(st.opts.stderr(), "tailpaw: could not draw the QR code: %v\n", err)
				} else {
					fmt.Fprint(out, code)
				}
				fmt.Fprintf(out, "\n%s\n", res.Pairing)
			}
			fmt.Fprintf(out, "\nTo pair a client on this LAN, run `tailpaw add --lan` there and give it this code:\n\n")
			fmt.Fprintf(out, "  Pairing code: %s\n\n", res.Code)
			fmt.Fprintf(out, "The code works once, until %s.\n", res.CodeExpiresAt.Local().Format("15:04:05"))
			if yes {
				fmt.Fprintln(out, "Every key that presents it is enrolled, without being shown here.")
				return nil
			}
			fmt.Fprintln(out, "Each key that asks with the code is shown here first. The client prints the same")
			fmt.Fprintln(out, "key: approve it only when the two match.")
			fmt.Fprintln(out, "\nWaiting for the window to close. Ctrl-C closes it now.")
			<-cmd.Context().Done()
			return nil
		},
	}
	dir.register(cmd, st)
	cmd.Flags().IntVar(&minutes, "minutes", 10, "how long the window stays open (1–60)")
	cmd.Flags().BoolVar(&yes, "yes", false, "enroll every key that presents the code, without approving keys here")
	return cmd
}

// pairingConsole is this terminal acting as the device's console while a
// pairing window is open: the agent asks it about each key, a person
// answers, and the answer goes back.
type pairingConsole struct {
	st     *state
	asks   chan agent.ControlConfirmRequest
	answer chan bool
	quit   chan struct{}
}

func (st *state) newPairingConsole() *pairingConsole {
	return &pairingConsole{
		st: st, asks: make(chan agent.ControlConfirmRequest), answer: make(chan bool), quit: make(chan struct{}),
	}
}

// answerOn has the console answer the agent's questions on conn, until
// close. One question is shown at a time: a person answers one question
// at a time, and the others wait for their turn within the time the
// device allows.
func (c *pairingConsole) answerOn(conn *protocol.Conn) {
	conn.Handle(agent.MethodConfirmEnroll, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var req agent.ControlConfirmRequest
		if err := protocol.DecodeParams(raw, &req); err != nil {
			return nil, err
		}
		select {
		case c.asks <- req:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-c.quit:
			return agent.ControlConfirmResult{}, nil
		}
		select {
		case ok := <-c.answer:
			return agent.ControlConfirmResult{Approved: ok}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-c.quit:
			return agent.ControlConfirmResult{}, nil
		}
	})
	go func() {
		out := c.st.opts.stdout()
		for {
			var req agent.ControlConfirmRequest
			select {
			case <-c.quit:
				return
			case req = <-c.asks:
			}
			fmt.Fprintln(out, "\nA client wants to pair with this device:")
			fmt.Fprintf(out, "  it calls itself   %s\n", orUnset(req.Name))
			fmt.Fprintf(out, "  its key is        %s\n", orUnset(req.Fingerprint))
			fmt.Fprintf(out, "  it connects from  %s\n", orUnset(req.Remote))
			fmt.Fprint(out, "The client prints the same key. Let it in? [y/N] ")
			line, err := c.st.readLine()
			ok := err == nil && (strings.EqualFold(line, "y") || strings.EqualFold(line, "yes"))
			select {
			case c.answer <- ok:
			case <-c.quit:
				return
			}
		}
	}()
}

// close stops answering. A question still waiting is left unanswered,
// which the device counts as a refusal.
func (c *pairingConsole) close() { close(c.quit) }

// orUnset is s, or a placeholder for an empty one.
func orUnset(s string) string {
	if s == "" {
		return "(not given)"
	}
	return s
}

func newAgentStatusCmd(st *state) *cobra.Command {
	var dir dataDirFlag
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show the running agent's state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			conn, done, err := st.control(dir.value)
			if err != nil {
				return failCmd(st, err)
			}
			defer done()
			status, err := call[protocol.PingRequest, agent.ControlStatus](cmd.Context(), conn, agent.MethodAgentStatus, protocol.PingRequest{})
			if err != nil {
				return failCmd(st, err)
			}
			if st.json {
				status.Device = client.WithoutSecrets(status.Device)
				return failCmd(st, st.emit(status, nil))
			}
			w := st.opts.stdout()
			fmt.Fprintf(w, "Agent %q (version %s), data in %s\n", status.Name, status.Version, status.DataDir)
			fmt.Fprintf(w, "  host key:   %s\n", status.HostKey)
			fmt.Fprintf(w, "  LAN:        %s\n", describeLANMode(status.Device.LAN.LANMode))
			if status.Device.LAN.DERPPort != 0 {
				fmt.Fprintf(w, "  LAN relay:  port %d, %s\n", status.Device.LAN.DERPPort, readyWord(status.Device.Tunnel.LANReady))
			}
			fmt.Fprintf(w, "  tunnel:     %s\n", describeTunnel(status.Device.Tunnel))
			fmt.Fprintf(w, "  shells:     %s\n", status.Device.Shells.Default)
			fmt.Fprintf(w, "  clients:    %d\n", len(status.Clients))
			switch {
			case status.Pairing.WindowOpen && status.Pairing.Attended:
				fmt.Fprintf(w, "  pairing:    open until %s, keys are confirmed on a terminal\n", status.Pairing.WindowUntil.Local().Format("15:04:05"))
			case status.Pairing.WindowOpen:
				fmt.Fprintf(w, "  pairing:    open until %s, every key with the code is enrolled\n", status.Pairing.WindowUntil.Local().Format("15:04:05"))
			default:
				fmt.Fprintln(w, "  pairing:    closed")
			}
			return nil
		},
	}
	dir.register(cmd, st)
	return cmd
}

// readyWord is whether a relay is ready, for a status line.
func readyWord(ready bool) string {
	if ready {
		return "ready"
	}
	return "not registered yet"
}

func newAgentDevicesCmd(st *state) *cobra.Command {
	var dir dataDirFlag
	cmd := &cobra.Command{
		Use:     "devices",
		Aliases: []string{"clients"},
		Short:   "List the clients allowed to connect",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			conn, done, err := st.control(dir.value)
			if err != nil {
				return failCmd(st, err)
			}
			defer done()
			res, err := call[agent.ControlClientsRequest, agent.ControlClientsResult](cmd.Context(), conn, agent.MethodAgentClients, agent.ControlClientsRequest{})
			if err != nil {
				return failCmd(st, err)
			}
			if res.Clients == nil {
				res.Clients = []clients.Client{} // a list in JSON, not null
			}
			return failCmd(st, st.emit(res.Clients, func(w io.Writer) {
				if len(res.Clients) == 0 {
					fmt.Fprintln(w, "No client has enrolled yet.")
					return
				}
				for _, c := range res.Clients {
					fmt.Fprintf(w, "%-16s %s  (enrolled %s via %s)\n", c.Name, c.Fingerprint, c.Created.Local().Format("2006-01-02 15:04"), c.Via)
				}
			}))
		},
	}
	dir.register(cmd, st)
	return cmd
}

func newAgentRevokeCmd(st *state) *cobra.Command {
	var (
		dir dataDirFlag
		all bool
	)
	cmd := &cobra.Command{
		Use:   "revoke <name|fingerprint>",
		Short: "Stop a client from connecting again",
		Long: "Stop a client from connecting again. The device stays paired: a key it has not\n" +
			"seen is refused after this just as before, through a tunnel as over the LAN.\n\n" +
			"With --all, forget every client and start over, as if nobody had ever paired:\n" +
			"the next key to reach the device through a relay is enrolled, without asking.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			req := agent.ControlRevokeRequest{All: all}
			if !all {
				if len(args) != 1 {
					return failCmd(st, usageErr("which client? give its name or fingerprint, or --all"))
				}
				if strings.HasPrefix(args[0], "SHA256:") {
					req.Fingerprint = args[0]
				} else {
					req.Name = args[0]
				}
			}
			conn, done, err := st.control(dir.value)
			if err != nil {
				return failCmd(st, err)
			}
			defer done()
			res, err := call[agent.ControlRevokeRequest, agent.ControlRevokeResult](cmd.Context(), conn, agent.MethodAgentRevoke, req)
			if err != nil {
				return failCmd(st, err)
			}
			return failCmd(st, st.emit(res, func(w io.Writer) {
				switch {
				case all:
					fmt.Fprintln(w, "Every client is forgotten, and the device starts over: the next key to reach it through a relay is enrolled.")
				case res.Revoked && res.Client != nil:
					fmt.Fprintf(w, "Revoked %s (%s).\n", res.Client.Name, res.Client.Fingerprint)
				default:
					fmt.Fprintln(w, "Nothing to revoke.")
				}
			}))
		},
	}
	dir.register(cmd, st)
	cmd.Flags().BoolVar(&all, "all", false, "forget every client, and start the device over")
	return cmd
}

func newAgentLogsCmd(st *state) *cobra.Command {
	var (
		dir   dataDirFlag
		lines int
	)
	cmd := &cobra.Command{
		Use:   "logs",
		Short: "Show the running agent's recent log lines",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			conn, done, err := st.control(dir.value)
			if err != nil {
				return failCmd(st, err)
			}
			defer done()
			res, err := call[agent.ControlLogsRequest, agent.ControlLogsResult](cmd.Context(), conn, agent.MethodAgentLogs, agent.ControlLogsRequest{Lines: lines})
			if err != nil {
				return failCmd(st, err)
			}
			if res.Lines == nil {
				res.Lines = []string{}
			}
			return failCmd(st, st.emit(res, func(w io.Writer) {
				if len(res.Lines) == 0 {
					fmt.Fprintln(w, "The agent has logged nothing yet.")
				}
				for _, line := range res.Lines {
					fmt.Fprintln(w, line)
				}
			}))
		},
	}
	dir.register(cmd, st)
	cmd.Flags().IntVar(&lines, "lines", 200, "how many of the last lines to show")
	return cmd
}

func newAgentStopCmd(st *state) *cobra.Command {
	var dir dataDirFlag
	cmd := &cobra.Command{
		Use:   "stop",
		Short: "Stop the running agent",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			conn, done, err := st.control(dir.value)
			if err != nil {
				return failCmd(st, err)
			}
			var res json.RawMessage
			err = conn.Call(cmd.Context(), agent.MethodAgentStop, protocol.PingRequest{}, &res)
			done()
			if err != nil && !errors.Is(err, protocol.ErrClosed) {
				return failCmd(st, err)
			}
			// The endpoint file goes away once the agent has shut down.
			endpoint := filepath.Join(st.dataDir(dir.value), agent.ControlFile)
			for {
				if _, err := os.Stat(endpoint); err != nil {
					break
				}
				select {
				case <-time.After(50 * time.Millisecond):
				case <-cmd.Context().Done():
					return nil
				}
			}
			return failCmd(st, st.emit(map[string]bool{"stopped": true}, func(w io.Writer) {
				fmt.Fprintln(w, "The agent has stopped.")
			}))
		},
	}
	dir.register(cmd, st)
	return cmd
}

func newAgentStartCmd(st *state) *cobra.Command {
	var (
		dir   dataDirFlag
		plain bool
	)
	cmd := &cobra.Command{
		Use:   "start",
		Short: "Start the agent in the background",
		Long: "Start the agent in the background, with the options it remembers from the last\n" +
			"`tailpaw agent run`, and wait until it answers. This does not make it start at\n" +
			"login: `tailpaw agent install` does.\n\n" +
			"On Windows the agent is started through a headless console host, which leaves no\n" +
			"window on the desktop. With --plain it is started as a plain detached process\n" +
			"instead, for a Windows where the headless host is not available.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dataDir := st.dataDir(dir.value)
			if status, running := agentRunning(cmd.Context(), dataDir); running {
				return failCmd(st, st.emit(map[string]any{"running": true, "started": false, "name": status.Name}, func(w io.Writer) {
					fmt.Fprintln(w, "The agent is already running.")
				}))
			}
			// A service is started by its manager, which then knows it
			// runs and can stop it; one more process would be neither,
			// and would lose the ports to it or take them from it.
			if st.opts.ServiceRegistered != nil && st.opts.ServiceRegistered() {
				return failCmd(st, &client.Error{
					Code:    client.ErrUnsupported,
					Message: "the agent on this machine is installed as the service " + agentinstall.Name,
					Hint:    "start it through its manager instead: " + serviceStartCommand(),
				})
			}
			exe, err := os.Executable()
			if err != nil {
				return failCmd(st, err)
			}
			if err := startDetached(exe, dataDir, plain); err != nil {
				return failCmd(st, err)
			}
			// It is up once it answers over its control channel.
			deadline := time.Now().Add(20 * time.Second)
			for {
				if status, running := agentRunning(cmd.Context(), dataDir); running {
					return failCmd(st, st.emit(map[string]any{"running": true, "started": true, "name": status.Name}, func(w io.Writer) {
						fmt.Fprintf(w, "The agent %q is running in the background.\n", status.Name)
					}))
				}
				if time.Now().After(deadline) {
					return failCmd(st, errors.New("the agent did not come up within 20 seconds; `tailpaw agent run` shows why"))
				}
				select {
				case <-time.After(200 * time.Millisecond):
				case <-cmd.Context().Done():
					return nil
				}
			}
		},
	}
	dir.register(cmd, st)
	cmd.Flags().BoolVar(&plain, "plain", false, "Windows: start as a plain detached process, without the headless console host")
	return cmd
}

// serviceStartCommand is how the Tailpaw service is started by hand on
// this platform.
func serviceStartCommand() string {
	if runtime.GOOS == "windows" {
		return "Start-Service " + agentinstall.Name + ", from an administrator window"
	}
	if runtime.GOOS == "darwin" {
		return "sudo launchctl kickstart system/com.tailpaw.agent"
	}
	return "sudo systemctl start tailpaw"
}

// agentRunning reports whether an agent serves dataDir, and its status.
func agentRunning(ctx context.Context, dataDir string) (agent.ControlStatus, bool) {
	conn, err := agent.DialControl(dataDir)
	if err != nil {
		return agent.ControlStatus{}, false
	}
	defer conn.Close() //nolint:errcheck
	var status agent.ControlStatus
	if conn.Call(ctx, agent.MethodAgentStatus, protocol.PingRequest{}, &status) != nil {
		return agent.ControlStatus{}, false
	}
	return status, true
}
