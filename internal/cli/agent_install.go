package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"tailpaw/internal/agent"
	"tailpaw/internal/agentinstall"
	"tailpaw/internal/protocol"
)

// Installing is what makes an agent start by itself and lets the LAN reach
// it; see package agentinstall for what that takes on each platform.

// installFlags are the options the install commands share.
type installFlags struct {
	dir                        dataDirFlag
	mode, profile, serviceUser string
	sshPort, relayPort         int
}

func (inf *installFlags) register(cmd *cobra.Command, st *state) {
	inf.dir.register(cmd, st)
	cmd.Flags().StringVar(&inf.mode, "mode", string(agentinstall.ModeUser), "user: start at login, in your session (no administrator); service: a system service, for an unattended device")
	cmd.Flags().StringVar(&inf.profile, "firewall-profile", agentinstall.FirewallPrivate, "Windows networks the firewall rules apply to: private,domain (the default) or any")
	cmd.Flags().StringVar(&inf.serviceUser, "service-user", "", "with --mode service on Linux and macOS: the account the agent runs as (default: root)")
	cmd.Flags().IntVar(&inf.sshPort, "ssh-port", agentinstall.DefaultSSHPort, "TCP port for direct SSH on the LAN")
	cmd.Flags().IntVar(&inf.relayPort, "relay-port", agentinstall.DefaultRelayPort, "TCP and UDP port of the LAN relay")
}

// dataDir is the data directory these flags mean. A system service has one
// of its own: the one of whoever installs it is not where it would look,
// and not where it should keep anything.
func (inf *installFlags) dataDir(st *state) string {
	if inf.dir.value == "" && inf.mode == string(agentinstall.ModeService) && st.opts.AgentDir == nil && os.Getenv(homeEnv) == "" {
		return agentinstall.ServiceDataDir(runtime.GOOS)
	}
	return st.dataDir(inf.dir.value)
}

func (inf *installFlags) options(dataDir string, dryRun bool) agentinstall.Options {
	return agentinstall.Options{
		Mode: agentinstall.Mode(inf.mode), DataDir: dataDir, FirewallProfile: inf.profile, ServiceUser: inf.serviceUser,
		SSHPort: inf.sshPort, RelayPort: inf.relayPort, DryRun: dryRun,
	}
}

// printReport renders what an install step did or would do.
func printReport(w io.Writer, rep agentinstall.Report) {
	for _, a := range rep.Actions {
		fmt.Fprintf(w, "  %s\n", a.Title)
		if a.Command != "" {
			fmt.Fprintf(w, "      %s\n", a.Command)
		}
		switch {
		case a.Err != "":
			fmt.Fprintf(w, "      failed: %s\n", firstLine(a.Err))
			if a.Output != "" {
				fmt.Fprintf(w, "      %s\n", a.Output)
			}
		case a.Skipped != "":
			fmt.Fprintf(w, "      skipped: %s\n", a.Skipped)
		}
	}
	for _, note := range rep.Notes {
		fmt.Fprintf(w, "\n  Note: %s\n", note)
	}
}

func firstLine(s string) string {
	s, _ = strings.CutSuffix(s, "\n")
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}

func newAgentInstallCmd(st *state) *cobra.Command {
	var (
		inf    installFlags
		dryRun bool
	)
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Make the agent start by itself, and let the LAN reach it",
		Long: "Make the agent start by itself, and let the LAN reach it.\n\n" +
			"In the default user mode it starts at your next login, in your session, and needs\n" +
			"no administrator. That is what debugging software with a user interface needs.\n" +
			"The firewall rules need an administrator on Windows: without one they are skipped,\n" +
			"and Windows then asks the first time the agent listens on a network. Answer Allow\n" +
			"access there. Cancelling makes Windows block tailpaw for good, on every network.\n" +
			"On macOS the same goes for its firewall, when that is on.\n\n" +
			"With --mode service a system service is registered instead, for a device nobody\n" +
			"logs in to. It needs an administrator on Windows and root elsewhere, and it gets no\n" +
			"desktop: a program with a user interface cannot be debugged there.\n\n" +
			"With --dry-run nothing is changed; the plan is printed instead.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir := inf.dataDir(st)
			in, err := agentinstall.New(inf.options(dir, dryRun), agentinstall.WithDialControl(dialControl))
			if err != nil {
				return failCmd(st, err)
			}
			rep, err := in.Install(cmd.Context())
			data := map[string]any{"platform": rep.Platform, "mode": rep.Mode, "actions": rep.Actions, "notes": notesOrEmpty(rep.Notes)}
			if err != nil {
				// What was done before the failure stands, and is shown.
				data["error"] = err.Error()
				if st.json {
					return failCmd(st, &dataError{err: err, data: data})
				}
				fmt.Fprintln(st.opts.stdout(), "Stopped half way:")
				printReport(st.opts.stdout(), rep)
				return failCmd(st, err)
			}
			var started bool
			var startErr error
			if !dryRun {
				started, startErr = st.startAfterInstall(cmd, dir, rep.Started)
			}
			data["agent_running"] = started
			if startErr != nil {
				data["start_error"] = startErr.Error()
			}
			return failCmd(st, st.emit(data, func(w io.Writer) {
				if dryRun {
					fmt.Fprintln(w, "This is what install would do:")
				} else {
					fmt.Fprintln(w, "Done:")
				}
				printReport(w, rep)
				if dryRun {
					return
				}
				switch {
				case startErr != nil:
					fmt.Fprintf(w, "\nThe agent was not started: %v. Start it with `tailpaw agent start`.\n", startErr)
				case started:
					fmt.Fprintln(w, "\nThe agent is running now.")
				default:
					fmt.Fprintln(w, "\nThe agent is already running.")
				}
				fmt.Fprintln(w, "Check that all is well with `tailpaw agent doctor`.")
			}))
		},
	}
	inf.register(cmd, st)
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print what would be done, and do nothing")
	return cmd
}

// startAfterInstall starts the agent once it is installed to start by
// itself, so that it does not have to wait for the next login, and reports
// whether it is running now. An agent that runs already is left alone.
// managed says the platform's manager is starting it, which leaves only the
// wait: a second one would compete with it for the data directory.
func (st *state) startAfterInstall(cmd *cobra.Command, dataDir string, managed bool) (bool, error) {
	if _, running := agentRunning(cmd.Context(), dataDir); running {
		return false, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	if !managed {
		if err := startDetached(exe, dataDir, false); err != nil {
			return false, err
		}
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, running := agentRunning(cmd.Context(), dataDir); running {
			return true, nil
		}
		if time.Now().After(deadline) {
			return false, errors.New("it did not come up within 20 seconds")
		}
		select {
		case <-time.After(200 * time.Millisecond):
		case <-cmd.Context().Done():
			return false, cmd.Context().Err()
		}
	}
}

func notesOrEmpty(notes []string) []string {
	if notes == nil {
		return []string{}
	}
	return notes
}

func orEmpty(findings []agentinstall.Finding) []agentinstall.Finding {
	if findings == nil {
		return []agentinstall.Finding{}
	}
	return findings
}

// dialControl reaches the agent's control channel within the caller's time.
func dialControl(ctx context.Context, dataDir string) (*protocol.Conn, error) {
	type result struct {
		conn *protocol.Conn
		err  error
	}
	done := make(chan result, 1)
	go func() {
		conn, err := agent.DialControl(dataDir)
		done <- result{conn, err}
	}()
	select {
	case r := <-done:
		return r.conn, r.err
	case <-ctx.Done():
		// A connection that still comes is nobody's: close it.
		go func() {
			if r := <-done; r.conn != nil {
				r.conn.Close() //nolint:errcheck
			}
		}()
		return nil, ctx.Err()
	}
}

func newAgentUninstallCmd(st *state) *cobra.Command {
	var (
		dir    dataDirFlag
		dryRun bool
	)
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Stop the agent from starting by itself",
		Long: "Undo `tailpaw agent install`: the autostart entry or the service goes, and the firewall\n" +
			"rules with it. The agent is stopped first when it runs. Its data, with the\n" +
			"device's identity and the clients it enrolled, is left alone.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dataDir := st.dataDir(dir.value)
			in, err := agentinstall.New(agentinstall.Options{DataDir: dataDir, DryRun: dryRun}, agentinstall.WithDialControl(dialControl))
			if err != nil {
				return failCmd(st, err)
			}
			if !dryRun {
				if conn, derr := agent.DialControl(dataDir); derr == nil {
					var res json.RawMessage
					conn.Call(cmd.Context(), agent.MethodAgentStop, protocol.PingRequest{}, &res) //nolint:errcheck // an agent that is not there is the goal
					conn.Close()                                                                  //nolint:errcheck
				}
			}
			rep, err := in.Uninstall(cmd.Context())
			data := map[string]any{"platform": rep.Platform, "mode": rep.Mode, "actions": rep.Actions, "notes": notesOrEmpty(rep.Notes)}
			if err != nil {
				// What was undone before the failure stands, and is shown.
				data["error"] = err.Error()
				if st.json {
					return failCmd(st, &dataError{err: err, data: data})
				}
			}
			if eerr := failCmd(st, st.emit(data, func(w io.Writer) {
				if dryRun {
					fmt.Fprintln(w, "This is what uninstall would do:")
				} else {
					fmt.Fprintln(w, "Done:")
				}
				printReport(w, rep)
			})); eerr != nil {
				return eerr
			}
			return failCmd(st, err)
		},
	}
	dir.register(cmd, st)
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print what would be done, and do nothing")
	return cmd
}

func newAgentDoctorCmd(st *state) *cobra.Command {
	var inf installFlags
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check that the agent starts by itself and can be reached",
		Long: "Check the agent's setup on this device and explain, in plain words, everything that\n" +
			"keeps it from starting by itself or from being reached on the LAN: whether it is\n" +
			"installed and running, the firewall rules and the network Windows is on right now,\n" +
			"the relay connection, and where the device is on its network. Nothing is changed.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir := inf.dataDir(st)
			findings, err := agentinstall.Doctor(cmd.Context(), inf.options(dir, false), agentinstall.WithDialControl(dialControl))
			if err != nil {
				return failCmd(st, err)
			}
			findings = orEmpty(findings)
			worst := ""
			for _, f := range findings {
				switch f.Severity {
				case agentinstall.SeverityError:
					worst = agentinstall.SeverityError
				case agentinstall.SeverityWarn:
					if worst == "" {
						worst = agentinstall.SeverityWarn
					}
				}
			}
			if err := failCmd(st, st.emit(map[string]any{"findings": findings, "worst": worst}, func(w io.Writer) {
				if len(findings) == 0 {
					fmt.Fprintln(w, "Nothing to report.")
				}
				for _, f := range findings {
					fmt.Fprintf(w, "%-6s %s\n", strings.ToUpper(f.Severity), f.Title)
					if f.Detail != "" {
						fmt.Fprintf(w, "       %s\n", f.Detail)
					}
					if f.Fix != "" {
						fmt.Fprintf(w, "       Fix: %s\n", f.Fix)
					}
				}
			})); err != nil {
				return err
			}
			// Something broken makes the exit status say so, for a script:
			// with --json the call is what succeeded, and data.worst says
			// what was found.
			if worst == agentinstall.SeverityError && !st.json {
				return ExitError{Code: 1}
			}
			return nil
		},
	}
	inf.register(cmd, st)
	return cmd
}

func newAgentFirewallCmd(st *state) *cobra.Command {
	var (
		inf    installFlags
		remove bool
		dryRun bool
	)
	cmd := &cobra.Command{
		Use:   "firewall",
		Short: "Let the LAN reach the agent through the firewall, or stop doing so",
		Long: "Make the firewall rules that let the LAN reach the agent, or remove them with\n" +
			"--remove. `tailpaw agent install` makes them too; this is for when they are\n" +
			"missing, such as after Windows asked and was answered Cancel, or for a device\n" +
			"whose agent is started by hand. On Windows and macOS it needs an administrator.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir := inf.dataDir(st)
			in, err := agentinstall.New(inf.options(dir, dryRun))
			if err != nil {
				return failCmd(st, err)
			}
			rep, err := in.Firewall(cmd.Context(), remove)
			data := map[string]any{"platform": rep.Platform, "actions": rep.Actions, "notes": notesOrEmpty(rep.Notes)}
			if err != nil {
				data["error"] = err.Error()
				if st.json {
					return failCmd(st, &dataError{err: err, data: data})
				}
			}
			if eerr := failCmd(st, st.emit(data, func(w io.Writer) {
				if dryRun {
					fmt.Fprintln(w, "This is what this would do:")
				} else {
					fmt.Fprintln(w, "Done:")
				}
				printReport(w, rep)
			})); eerr != nil {
				return eerr
			}
			return failCmd(st, err)
		},
	}
	inf.register(cmd, st)
	cmd.Flags().BoolVar(&remove, "remove", false, "remove the firewall rules instead of making them")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print what would be done, and do nothing")
	return cmd
}
