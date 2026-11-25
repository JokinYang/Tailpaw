// Package cli is the tailpaw command line: `tailpaw agent …` for the device
// side, and the commands an AI agent or a person uses to reach devices.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"tailpaw/internal/agent"
	"tailpaw/internal/protocol"
)

// Options configure the command line.
type Options struct {
	Version string
	// Stdout and Stderr are where output goes. Nil means os.Stdout and
	// os.Stderr.
	Stdout, Stderr io.Writer
	// AgentDir returns where the agent keeps its data. Nil means the
	// user's configuration directory plus "tailpaw/agent".
	AgentDir func() string
	// ClientDir returns where the local tool keeps its data: the device
	// registry and the SSH key. Nil means the user's configuration
	// directory plus "tailpaw".
	ClientDir func() string
}

// Execute runs the command line and returns what to exit with; see ExitCode.
func Execute(ctx context.Context, opts Options, args []string) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	root := NewRoot(opts)
	root.SetArgs(args)
	root.SetOut(opts.stdout())
	root.SetErr(opts.stderr())
	return root.ExecuteContext(ctx)
}

func (o Options) stdout() io.Writer {
	if o.Stdout != nil {
		return o.Stdout
	}
	return os.Stdout
}

func (o Options) stderr() io.Writer {
	if o.Stderr != nil {
		return o.Stderr
	}
	return os.Stderr
}

func (o Options) agentDir() string {
	if o.AgentDir != nil {
		return o.AgentDir()
	}
	return filepath.Join(userConfigDir(), "tailpaw", "agent")
}

func (o Options) clientDir() string {
	if o.ClientDir != nil {
		return o.ClientDir()
	}
	return filepath.Join(userConfigDir(), "tailpaw")
}

// userConfigDir is the user's configuration directory.
func userConfigDir() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return dir
}

// errSilent tells cobra not to print the error again.
var errSilent = errors.New("")

// state is what the commands share: the options, and the flags.
type state struct {
	opts Options
	// json makes every command print its result as JSON, for programs.
	json bool
}

// NewRoot builds the command tree.
func NewRoot(opts Options) *cobra.Command {
	st := &state{opts: opts}
	root := &cobra.Command{
		Use:   "tailpaw",
		Short: "Let an AI agent debug software on remote devices",
		Long: "Tailpaw lets an AI agent run commands, read files and forward ports on a\n" +
			"remote device over SSH, reached directly on the LAN or through a tailcat\n" +
			"tunnel. One binary, two roles: `tailpaw agent …` runs on the device,\n" +
			"everything else runs where the agent is.",
		Version:       opts.Version,
		SilenceUsage:  true, // the command has said what went wrong.
		SilenceErrors: true,
	}
	root.PersistentFlags().BoolVar(&st.json, "json", false, "print results as JSON")
	root.SetVersionTemplate("tailpaw {{.Version}} {{.GoVersion}}\n")

	root.AddCommand(newLocalCmds(st)...)
	root.AddCommand(newVersionCmd(st), newAgentCmd(st))
	return root
}

// print writes v as indented JSON, the shape of every --json result.
func (st *state) print(v any) error {
	enc := json.NewEncoder(st.opts.stdout())
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func newVersionCmd(st *state) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			fmt.Fprintf(st.opts.stdout(), "tailpaw %s %s %s/%s\n", st.opts.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
			return nil
		},
	}
}

func newAgentCmd(st *state) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "agent",
		Short: "Run and manage the agent on a device",
	}
	cmd.AddCommand(newAgentRunCmd(st), newAgentStatusCmd(st), newAgentPairCmd(st), newAgentDevicesCmd(st), newAgentRevokeCmd(st))
	return cmd
}

func newAgentRunCmd(st *state) *cobra.Command {
	var (
		dataDir, name string
		sshPort       int
	)
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run the agent in the foreground",
		Long: "Run the agent in the foreground: it serves SSH on the LAN and answers LAN discovery, and, once a pairing string has been used, through a tunnel. Stop it with Ctrl-C.\n\n" +
			"The first key that connects through a tunnel is enrolled without ceremony; over the LAN, a key needs a pairing code from `tailpaw agent pair`.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir := dataDir
			if dir == "" {
				dir = st.opts.agentDir()
			}
			agentLogf := func(format string, args ...any) {
				fmt.Fprintf(st.opts.stderr(), format+"\n", args...)
			}
			a, err := agent.New(agent.Config{
				DataDir: dir, Name: name, Version: st.opts.Version, SSHPort: sshPort, DiscoverPort: 47474,
				Logf: agentLogf,
			})
			if err != nil {
				return failCmd(st, err)
			}
			out := st.opts.stdout()
			fmt.Fprintf(out, "Tailpaw agent %q, data in %s\n", a.Name(), dir)
			if sshPort > 0 {
				fmt.Fprintf(out, "Direct SSH on the LAN: port %d\n", sshPort)
			}
			if a.ClientCount() == 0 {
				fmt.Fprintln(out, "No client has paired yet: the first key to connect through a tunnel is enrolled.")
			}
			fmt.Fprintln(out, "Press Ctrl-C to stop.")
			return failCmd(st, a.Run(cmd.Context()))
		},
	}
	f := cmd.Flags()
	f.StringVar(&dataDir, "data-dir", "", "where the agent keeps its data (default "+st.opts.agentDir()+")")
	f.StringVar(&name, "name", "", "the device's name (default: the host name)")
	f.IntVar(&sshPort, "ssh-port", 47474, "TCP port for direct SSH on the LAN; -1 turns the listener off")
	return cmd
}

// control connects to the agent that runs with this data directory.
func (st *state) control(dataDir string) (*protocol.Conn, func(), error) {
	dir := dataDir
	if dir == "" {
		dir = st.opts.agentDir()
	}
	conn, err := agent.DialControl(dir)
	if err != nil {
		return nil, nil, err
	}
	return conn, func() { conn.Close() }, nil //nolint:errcheck // done with it
}

// call is a typed call to the running agent's control channel.
func call[Req, Res any](ctx context.Context, conn *protocol.Conn, method string, req Req) (Res, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var res Res
	err := conn.Call(ctx, method, req, &res)
	return res, err
}

func newAgentStatusCmd(st *state) *cobra.Command {
	var dataDir string
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show the running agent's state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			conn, done, err := st.control(dataDir)
			if err != nil {
				return failCmd(st, err)
			}
			defer done()
			status, err := call[protocol.PingRequest, agent.ControlStatus](cmd.Context(), conn, agent.MethodAgentStatus, protocol.PingRequest{})
			if err != nil {
				return failCmd(st, err)
			}
			return st.emit(status, func(w io.Writer) {
				fmt.Fprintf(w, "Agent %q (version %s), data in %s\n", status.Name, status.Version, status.DataDir)
				if status.SSHAddr != "" {
					fmt.Fprintf(w, "  direct SSH:  %s\n", status.SSHAddr)
				}
				fmt.Fprintf(w, "  host key:    %s\n", status.HostKey)
				fmt.Fprintf(w, "  LAN mode:    %s\n", status.Device.LAN.LANMode)
				if status.Device.Tunnel.WANAddr != "" {
					fmt.Fprintf(w, "  tunnel:      %s (ready: %v)\n", redact(status.Device.Tunnel.WANAddr), status.Device.Tunnel.WANReady)
				} else {
					fmt.Fprintln(w, "  tunnel:      none")
				}
				fmt.Fprintf(w, "  clients:     %d\n", len(status.Clients))
				if status.Pairing.WindowOpen {
					fmt.Fprintf(w, "  pairing:     open until %s\n", status.Pairing.WindowUntil.Local().Format(time.RFC3339))
				} else {
					fmt.Fprintln(w, "  pairing:     closed")
				}
			})
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", "", "where the agent keeps its data (default "+st.opts.agentDir()+")")
	return cmd
}

func newAgentPairCmd(st *state) *cobra.Command {
	var (
		dataDir string
		minutes int
	)
	cmd := &cobra.Command{
		Use:   "pair",
		Short: "Let another client enroll over the LAN",
		Long: "Open a pairing window during which a client on the LAN can enroll its\n" +
			"key with the code printed here. The code works once and stops working\n" +
			"after five wrong guesses.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			conn, done, err := st.control(dataDir)
			if err != nil {
				return failCmd(st, err)
			}
			defer done()
			res, err := call[agent.ControlPairRequest, agent.ControlPairResult](cmd.Context(), conn, agent.MethodAgentPair, agent.ControlPairRequest{Minutes: minutes})
			if err != nil {
				return failCmd(st, err)
			}
			return st.emit(res, func(w io.Writer) {
				fmt.Fprintf(w, "Pairing code: %s\n", res.Code)
				fmt.Fprintf(w, "On the client, within %s:\n\n  tailpaw add --lan\n\n", time.Until(res.CodeExpiresAt).Round(time.Second))
			})
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", "", "where the agent keeps its data (default "+st.opts.agentDir()+")")
	cmd.Flags().IntVar(&minutes, "minutes", 10, "how long the window stays open (1–60)")
	return cmd
}

func newAgentDevicesCmd(st *state) *cobra.Command {
	var dataDir string
	cmd := &cobra.Command{
		Use:     "devices",
		Aliases: []string{"clients"},
		Short:   "List the clients allowed to connect",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			conn, done, err := st.control(dataDir)
			if err != nil {
				return failCmd(st, err)
			}
			defer done()
			res, err := call[agent.ControlClientsRequest, agent.ControlClientsResult](cmd.Context(), conn, agent.MethodAgentClients, agent.ControlClientsRequest{})
			if err != nil {
				return failCmd(st, err)
			}
			return st.emit(res.Clients, func(w io.Writer) {
				if len(res.Clients) == 0 {
					fmt.Fprintln(w, "No client has enrolled yet.")
					return
				}
				for _, c := range res.Clients {
					fmt.Fprintf(w, "%-16s %s  (enrolled %s via %s)\n", c.Name, c.Fingerprint, c.Created.Local().Format("2006-01-02 15:04"), c.Via)
				}
			})
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", "", "where the agent keeps its data (default "+st.opts.agentDir()+")")
	return cmd
}

func newAgentRevokeCmd(st *state) *cobra.Command {
	var dataDir string
	cmd := &cobra.Command{
		Use:   "revoke <name|fingerprint>",
		Short: "Stop a client from connecting again",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			conn, done, err := st.control(dataDir)
			if err != nil {
				return failCmd(st, err)
			}
			defer done()
			req := agent.ControlRevokeRequest{Name: args[0]}
			if strings.HasPrefix(args[0], "SHA256:") {
				req = agent.ControlRevokeRequest{Fingerprint: args[0]}
			}
			res, err := call[agent.ControlRevokeRequest, agent.ControlRevokeResult](cmd.Context(), conn, agent.MethodAgentRevoke, req)
			if err != nil {
				return failCmd(st, err)
			}
			return st.emit(res, func(w io.Writer) {
				if res.Revoked {
					fmt.Fprintf(w, "Revoked %s (%s).\n", res.Client.Name, res.Client.Fingerprint)
				} else {
					fmt.Fprintln(w, "Nothing to revoke.")
				}
			})
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", "", "where the agent keeps its data (default "+st.opts.agentDir()+")")
	return cmd
}

// redact shortens a secret so a status line does not carry it whole.
func redact(s string) string {
	if len(s) <= 12 {
		return s + "…"
	}
	return s[:12] + "…"
}
