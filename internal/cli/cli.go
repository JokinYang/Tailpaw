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
}

// Execute runs the command line and returns what to exit with.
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
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "tailpaw", "agent")
}

// state is what the commands share: options, and the flags.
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
		Version: opts.Version,
		// Errors are reported once, here, in the caller's words; the
		// usage text has been printed for flag errors already.
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().BoolVar(&st.json, "json", false, "print results as JSON")
	root.SetVersionTemplate("tailpaw {{.Version}} {{.GoVersion}}\n")

	root.AddCommand(newVersionCmd(st), newAgentCmd(st))
	return root
}

func newAgentCmd(st *state) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "agent",
		Short: "Run and manage the agent on a device",
	}
	cmd.AddCommand(newAgentRunCmd(st), newAgentStatusCmd(st), newAgentPairCmd(st), newAgentDevicesCmd(st), newAgentRevokeCmd(st))
	return cmd
}

func (st *state) print(v any) error {
	if st.json {
		enc := json.NewEncoder(st.opts.stdout())
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	return nil
}

// fail prints an error the way the user should see it.
func fail(cmd *cobra.Command, opts Options, err error) error {
	opts.stderr().Write([]byte("tailpaw: " + err.Error() + "\n")) //nolint:errcheck // stderr
	return errSilent
}

// errSilent tells cobra not to print the error again.
var errSilent = errors.New("")

func newAgentRunCmd(st *state) *cobra.Command {
	var (
		dataDir, name string
		sshPort       int
	)
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run the agent in the foreground",
		Long: "Run the agent in the foreground: it serves SSH on the LAN and, once a\n" +
			"pairing string has been used, through a tunnel. Stop it with Ctrl-C.\n\n" +
			"The first key that connects through a tunnel is enrolled without\n" +
			"ceremony; over the LAN, a key needs a pairing code from\n" +
			"`tailpaw agent pair`.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			dataDir = st.resolveDir(dataDir)
			agentLogf := func(format string, args ...any) {
				fmt.Fprintf(st.opts.stderr(), format+"\n", args...)
			}
			a, err := agent.New(agent.Config{
				DataDir: dataDir, Name: name, Version: st.opts.Version, SSHPort: sshPort,
				Logf: agentLogf,
			})
			if err != nil {
				return fail(cmd, st.opts, err)
			}
			out := st.opts.stdout()
			fmt.Fprintf(out, "Tailpaw agent %q, data in %s\n", a.Name(), dataDir)
			if sshPort > 0 {
				fmt.Fprintf(out, "Direct SSH on the LAN: port %d\n", sshPort)
			}
			if a.ClientCount() == 0 {
				fmt.Fprintln(out, "No client has paired yet: the first key to connect through a tunnel is enrolled.")
			}
			fmt.Fprintln(out, "Press Ctrl-C to stop.")
			if err := a.Run(cmd.Context()); err != nil {
				return fail(cmd, st.opts, err)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&dataDir, "data-dir", "", "where the agent keeps its data")
	f.StringVar(&name, "name", "", "the device's name (default: the host name)")
	f.IntVar(&sshPort, "ssh-port", 47474, "TCP port for direct SSH on the LAN; -1 turns the listener off")
	return cmd
}

// resolveDir turns the flag's value into a directory path.
func (st *state) resolveDir(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return st.opts.agentDir()
}

// control connects to the agent that runs with this data directory.
func (st *state) control(dataDir string) (*protocol.Conn, func(), error) {
	conn, err := agent.DialControl(st.resolveDir(dataDir))
	if err != nil {
		return nil, nil, err
	}
	return conn, func() { conn.Close() }, nil //nolint:errcheck // done with it
}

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
		RunE: func(cmd *cobra.Command, _ []string) error {
			conn, done, err := st.control(dataDir)
			if err != nil {
				return fail(cmd, st.opts, err)
			}
			defer done()
			stt, err := call[protocol.PingRequest, agent.ControlStatus](cmd.Context(), conn, agent.MethodAgentStatus, protocol.PingRequest{})
			if err != nil {
				return fail(cmd, st.opts, err)
			}
			if st.json {
				return st.print(stt)
			}
			out := st.opts.stdout()
			fmt.Fprintf(out, "Agent %q (version %s), data in %s\n", stt.Name, stt.Version, stt.DataDir)
			if stt.SSHAddr != "" {
				fmt.Fprintf(out, "  direct SSH:  %s\n", stt.SSHAddr)
			}
			fmt.Fprintf(out, "  host key:    %s\n", stt.HostKey)
			fmt.Fprintf(out, "  LAN mode:    %s\n", stt.Device.LAN.LANMode)
			if stt.Device.Tunnel.WANAddr != "" {
				fmt.Fprintf(out, "  tunnel:      %s (ready: %v)\n", redact(stt.Device.Tunnel.WANAddr), stt.Device.Tunnel.WANReady)
			} else {
				fmt.Fprintln(out, "  tunnel:      none")
			}
			fmt.Fprintf(out, "  clients:     %d\n", len(stt.Clients))
			if stt.Pairing.WindowOpen {
				fmt.Fprintf(out, "  pairing:     open until %s\n", stt.Pairing.WindowUntil.Local().Format(time.RFC3339))
			} else {
				fmt.Fprintln(out, "  pairing:     closed")
			}
			return nil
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
		RunE: func(cmd *cobra.Command, _ []string) error {
			conn, done, err := st.control(dataDir)
			if err != nil {
				return fail(cmd, st.opts, err)
			}
			defer done()
			res, err := call[agent.ControlPairRequest, agent.ControlPairResult](cmd.Context(), conn, agent.MethodAgentPair, agent.ControlPairRequest{Minutes: minutes})
			if err != nil {
				return fail(cmd, st.opts, err)
			}
			if st.json {
				return st.print(res)
			}
			out := st.opts.stdout()
			fmt.Fprintf(out, "Pairing code: %s\n", res.Code)
			fmt.Fprintf(out, "On the client, within %s:\n\n  tailpaw add --lan\n\n", time.Until(res.ExpiresAt).Round(time.Second))
			return nil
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
		RunE: func(cmd *cobra.Command, _ []string) error {
			conn, done, err := st.control(dataDir)
			if err != nil {
				return fail(cmd, st.opts, err)
			}
			defer done()
			res, err := call[agent.ControlClientsRequest, agent.ControlClientsResult](cmd.Context(), conn, agent.MethodAgentClients, agent.ControlClientsRequest{})
			if err != nil {
				return fail(cmd, st.opts, err)
			}
			if st.json {
				return st.print(res)
			}
			out := st.opts.stdout()
			if len(res.Clients) == 0 {
				fmt.Fprintln(out, "No client has enrolled yet.")
				return nil
			}
			for _, c := range res.Clients {
				fmt.Fprintf(out, "%-16s %s  (enrolled %s via %s)\n", c.Name, c.Fingerprint, c.Created.Local().Format("2006-01-02 15:04"), c.Via)
			}
			return nil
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
				return fail(cmd, st.opts, err)
			}
			defer done()
			req := agent.ControlRevokeRequest{Name: args[0]}
			if strings.HasPrefix(args[0], "SHA256:") {
				req = agent.ControlRevokeRequest{Fingerprint: args[0]}
			}
			res, err := call[agent.ControlRevokeRequest, agent.ControlRevokeResult](cmd.Context(), conn, agent.MethodAgentRevoke, req)
			if err != nil {
				return fail(cmd, st.opts, err)
			}
			if st.json {
				return st.print(res)
			}
			if res.Revoked {
				fmt.Fprintf(st.opts.stdout(), "Revoked %s (%s).\n", res.Client.Name, res.Client.Fingerprint)
			} else {
				fmt.Fprintln(st.opts.stdout(), "Nothing to revoke.")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", "", "where the agent keeps its data (default "+st.opts.agentDir()+")")
	return cmd
}

// redact shortens a secret so a log or a status line does not carry it whole.
func redact(s string) string {
	if len(s) <= 12 {
		return s + "…"
	}
	return s[:12] + "…"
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
