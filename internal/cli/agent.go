package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"tailpaw/internal/agent"
	"tailpaw/internal/agentinstall"
	"tailpaw/internal/discover"
	"tailpaw/internal/winsvc"
)

// The device side of the command line. `agent run` serves in the
// foreground; every other agent command talks to a running agent over its
// control channel, which needs nothing but the data directory.

func newAgentCmd(st *state) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "agent",
		Short: "Run and manage the agent on a device",
		Long: "Run and manage the agent on a device: `tailpaw agent run` serves in the\n" +
			"foreground, `tailpaw agent install` makes it start by itself, and the rest\n" +
			"(`status`, `pair`, `devices`, `revoke`, `logs`, `doctor`, …) talk to the agent\n" +
			"that is running.",
	}
	cmd.AddCommand(
		newAgentRunCmd(st), newAgentPairCmd(st), newAgentStatusCmd(st), newAgentDevicesCmd(st),
		newAgentRevokeCmd(st), newAgentLogsCmd(st), newAgentStopCmd(st), newAgentStartCmd(st),
		newAgentInstallCmd(st), newAgentUninstallCmd(st), newAgentDoctorCmd(st), newAgentFirewallCmd(st),
	)
	return cmd
}

// configFile is where `agent run` remembers how it was last told to run,
// so that a start by the login system, with no flags, runs the same way.
const configFile = "config.json"

// Port values in runOptions: below zero turns a listener off, zero picks
// a free port.
const (
	portOff = -1
)

// runOptions are how an agent is to run, as `agent run` takes them and as
// they are remembered in config.json.
type runOptions struct {
	Version int    `json:"version"`
	Name    string `json:"name,omitempty"`
	// Bind is the interface to serve on. Empty means all of them.
	Bind string `json:"bind,omitempty"`
	// SSHPort, RelayPort and DiscoverPort are the ports of the direct SSH
	// listener, of the embedded relay and of discovery.
	SSHPort      int `json:"ssh_port"`
	RelayPort    int `json:"relay_port"`
	DiscoverPort int `json:"discover_port"`
	// Discovery is open, hidden or off.
	Discovery discover.Mode `json:"discovery,omitempty"`
	Multicast bool          `json:"multicast,omitempty"`
	// WAN serves the device through the public relays.
	WAN        bool   `json:"wan"`
	RegionID   int    `json:"derp_region,omitempty"`
	DERPMapURL string `json:"derpmap_url,omitempty"`
	Shell      string `json:"shell,omitempty"`
}

func defaultRunOptions() runOptions {
	return runOptions{
		Version: 1, SSHPort: discover.DefaultPort, RelayPort: agent.DefaultRelayPort,
		DiscoverPort: discover.DefaultPort, WAN: true,
	}
}

// loadRunOptions reads the remembered options, and gives the defaults when
// there are none.
func loadRunOptions(dataDir string) (runOptions, error) {
	o := defaultRunOptions()
	data, err := os.ReadFile(filepath.Join(dataDir, configFile))
	if errors.Is(err, os.ErrNotExist) {
		return o, nil
	}
	if err != nil {
		return o, err
	}
	if err := json.Unmarshal(data, &o); err != nil {
		return o, fmt.Errorf("the agent's saved options in %s do not parse: %w", configFile, err)
	}
	if o.Version != 1 {
		return o, fmt.Errorf("the agent's saved options in %s have version %d, want 1", configFile, o.Version)
	}
	return o, nil
}

// save remembers the options for the next start. It makes the data
// directory if this is the device's first run, since the agent keeps its
// identity there and reads the options back.
func (o runOptions) save(dataDir string) error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(o, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dataDir, configFile), append(data, '\n'), 0o600)
}

// listenAddr is where a listener listens: on the interface and the port.
func (o runOptions) listenAddr(port int) string {
	return net.JoinHostPort(o.Bind, strconv.Itoa(max(port, 0)))
}

// config turns the options into what the agent takes.
func (o runOptions) config(dataDir, version string, logf, debugf func(string, ...any)) agent.Config {
	cfg := agent.Config{
		DataDir: dataDir, Name: o.Name, Version: version, DefaultShell: o.Shell,
		DiscoverPort: o.DiscoverPort, DiscoverBind: o.Bind,
		DiscoverMode: o.Discovery, DiscoverMulticast: o.Multicast,
		WAN: o.WAN, RegionID: o.RegionID, DERPMapURL: o.DERPMapURL,
		Logf: logf, Debugf: debugf,
	}
	if o.SSHPort > portOff {
		cfg.SSHPort = o.SSHPort
		cfg.SSHBind = o.listenAddr(o.SSHPort)
	} else {
		cfg.SSHPort = portOff
	}
	if o.RelayPort > portOff {
		cfg.RelayAddr = o.listenAddr(o.RelayPort)
		cfg.STUNAddr = cfg.RelayAddr
	}
	return cfg
}

func newAgentRunCmd(st *state) *cobra.Command {
	fc := runFlagValues{}
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run the agent in the foreground",
		Long: "Run the agent in the foreground. It serves SSH on the LAN, answers LAN discovery, and\n" +
			"serves through the public relays; stop it with Ctrl-C.\n\n" +
			"On its first day the device enrolls the first key that reaches it through a relay,\n" +
			"since getting there takes the pairing string. From then on a new key is enrolled only\n" +
			"while `tailpaw agent pair` has a window open, and only if it is approved here.\n\n" +
			"The options given here are remembered, so that the agent runs the same way when the\n" +
			"login system starts it with no options at all.\n\n" +
			"Started by the Windows service manager (`tailpaw agent install --mode service`), it\n" +
			"runs as that service instead: the manager is told it runs once it serves and\n" +
			"stops it through the manager, and it reports to agent.log in its data\n" +
			"directory, since it has no terminal.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if winsvc.InService() {
				// No console, and no Ctrl-C to wait for: the service
				// manager starts it, stops it, and has to be kept told.
				return failCmd(st, st.runAsService(cmd, &fc))
			}
			dir, opts, err := st.runSetup(cmd, &fc)
			if err != nil {
				return failCmd(st, err)
			}
			// toStderr is one writer at a time: the tunnel and the sessions
			// of a device report from goroutines of their own.
			toStderr := st.stderrLine
			debug := func(string, ...any) {}
			if fc.verbose {
				debug = toStderr
			}
			a, err := agent.New(opts.config(dir, st.opts.Version, toStderr, debug))
			if err != nil {
				return failCmd(st, err)
			}
			out := st.opts.stdout()
			fmt.Fprintf(out, "Tailpaw agent %q, data in %s\n", a.Name(), dir)
			fmt.Fprintf(out, "Host key: %s\n", a.HostKeyFingerprint())
			switch {
			case opts.SSHPort > portOff && opts.RelayPort > portOff:
				fmt.Fprintf(out, "On the LAN: SSH on port %d, the LAN relay on port %d.\n", max(opts.SSHPort, 0), max(opts.RelayPort, 0))
			case opts.SSHPort > portOff:
				fmt.Fprintf(out, "On the LAN: SSH on port %d.\n", max(opts.SSHPort, 0))
			case opts.RelayPort > portOff:
				fmt.Fprintf(out, "On the LAN: through the LAN relay on port %d only.\n", max(opts.RelayPort, 0))
			}
			if !opts.WAN {
				fmt.Fprintln(out, "The public relay is off: only this device's LAN can reach it.")
			}
			if a.ClientCount() == 0 {
				fmt.Fprintln(out, "No client has paired yet.")
			}
			fmt.Fprintln(out, "Pair a client with `tailpaw agent pair` in another terminal. Press Ctrl-C to stop.")
			return failCmd(st, a.Run(cmd.Context()))
		},
	}
	fc.register(cmd.Flags(), st.opts.agentDir())
	return cmd
}

// runSetup is what `agent run` needs before the agent can be built: the
// data directory, and the options to run with, this run's flags remembered
// for the starts to come. It makes no agent, so that a start that is not
// to print, the service manager's, fails in the same words as another.
func (st *state) runSetup(cmd *cobra.Command, fc *runFlagValues) (string, runOptions, error) {
	dir := st.dataDir(fc.dataDir)
	opts, err := loadRunOptions(dir)
	if err != nil {
		return "", opts, err
	}
	if fc.anyChanged(cmd) {
		if opts, err = fc.resolve(); err != nil {
			return "", opts, err
		}
		if err := opts.save(dir); err != nil {
			return "", opts, fmt.Errorf("remembering the options in %s: %w", configFile, err)
		}
	}
	if opts.SSHPort <= portOff && opts.RelayPort <= portOff && !opts.WAN {
		return "", opts, errors.New("nothing could reach this device: SSH, the LAN relay and the public relay are all off")
	}
	return dir, opts, nil
}

// runAsService is `agent run` as the Windows service manager starts it:
// under the manager, and reporting to agent.log in the data directory.
// It returns once the manager has had the agent stopped, or the agent has
// ended on its own.
func (st *state) runAsService(cmd *cobra.Command, fc *runFlagValues) error {
	logf, closeLog := serviceLog(st.dataDir(fc.dataDir))
	defer closeLog()
	// stderr and stdout are nowhere in a service. Should anything on the
	// way to the agent print to them, it lands in the log, and not on a
	// handle that is not there. What keeps the agent from starting is
	// said by serviceAgent.
	saved := st.opts
	st.opts.Stdout, st.opts.Stderr = serviceWriter{logf}, serviceWriter{logf}
	defer func() { st.opts = saved }()
	serve := func(ctx context.Context, ready func()) error {
		return st.serviceAgent(ctx, func() (string, runOptions, error) { return st.runSetup(cmd, fc) }, fc.verbose, logf, ready)
	}
	return winsvc.Run(agentinstall.Name, logf, serve)
}

// serviceAgent is the agent under the service manager: what setup gives it,
// run until ctx ends. ready is how the manager hears that the service runs:
// it hears it once the agent serves, not when the process does, so that a
// service listed as running serves. Why the agent could not start, or
// ended badly, is said in the log: the manager is told only a number, and
// the service has no terminal to print the reason to. An agent that ends
// because it was asked to has ended cleanly.
func (st *state) serviceAgent(ctx context.Context, setup func() (string, runOptions, error), verbose bool, logf func(format string, args ...any), ready func()) error {
	dir, opts, err := setup()
	if err != nil {
		logf("agent: it could not start: %v", err)
		return err
	}
	debug := func(string, ...any) {}
	if verbose {
		debug = logf
	}
	cfg := opts.config(dir, st.opts.Version, logf, debug)
	var a *agent.Agent
	cfg.Serving = func() {
		logf("agent %s: serving; its data is in %s", a.Name(), dir)
		ready()
	}
	a, err = agent.New(cfg)
	if err != nil {
		logf("agent: it could not start: %v", err)
		return err
	}
	if err := a.Run(ctx); err != nil {
		logf("agent: it ended badly: %v", err)
		return err
	}
	return nil
}

const (
	// serviceLogFile is where an agent started by the service manager
	// reports, in its data directory.
	serviceLogFile = "agent.log"
	// serviceLogRotate is when it is put aside as agent.log.1, at a start:
	// a service runs for as long as the machine does, and the one file
	// would grow for as long.
	serviceLogRotate = 4 << 20
)

// serviceLog opens the service's log: agent.log in dir, each line with the
// time before it. It returns what logs, and what closes the file. When the
// file cannot be had, what logs keeps quiet: the agent runs on, and it has
// nowhere else to say anything.
func serviceLog(dir string) (logf func(format string, args ...any), close func()) {
	quiet := func(string, ...any) {}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return quiet, func() {}
	}
	path := filepath.Join(dir, serviceLogFile)
	if info, err := os.Stat(path); err == nil && info.Size() >= serviceLogRotate {
		os.Rename(path, path+".1") //nolint:errcheck // the log goes on in the same file, then
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return quiet, func() {}
	}
	var mu sync.Mutex
	line := func(s string) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintln(f, time.Now().Format(time.RFC3339)+" "+s) //nolint:errcheck // nowhere to say it
	}
	return func(format string, args ...any) { line(fmt.Sprintf(format, args...)) }, func() { f.Close() } //nolint:errcheck
}

// serviceWriter is the service's log as an io.Writer: each line written to
// it is a line of the log. What is written without a line end is kept
// until the end comes.
type serviceWriter struct {
	logf func(format string, args ...any)
}

func (w serviceWriter) Write(p []byte) (int, error) {
	w.logf("%s", strings.TrimSuffix(string(p), "\n"))
	return len(p), nil
}

// runFlagValues are `agent run`'s flags.
type runFlagValues struct {
	dataDir, name, bind, lanMode, discovery, derpMapURL, shell string
	multicast, noWan, verbose                                  bool
	sshPort, relayPort, discoverPort, regionID                 int
}

func (fc *runFlagValues) register(f flagSetter, defaultDir string) {
	f.StringVar(&fc.dataDir, "data-dir", "", "where the agent keeps its data (default "+defaultDir+")")
	f.StringVar(&fc.name, "name", "", "the device's name (default: the host name)")
	f.StringVar(&fc.bind, "bind", "", "the network address to serve on (default: every interface)")
	f.IntVar(&fc.sshPort, "ssh-port", discover.DefaultPort, "TCP port for direct SSH on the LAN; -1 turns the listener off, 0 picks a free one")
	f.IntVar(&fc.relayPort, "relay-port", agent.DefaultRelayPort, "TCP and UDP port of the LAN relay, for the LAN tunnel; -1 turns it off")
	f.StringVar(&fc.lanMode, "lan-mode", "both", "how the LAN reaches this device: both, direct (SSH only) or tunnel (relay only)")
	f.IntVar(&fc.discoverPort, "discover-port", discover.DefaultPort, "UDP port that answers `tailpaw discover`; -1 turns it off")
	f.StringVar(&fc.discovery, "discovery", "open", "which probes to answer: open (all), hidden (only ones addressed to this device) or off")
	f.BoolVar(&fc.multicast, "multicast", false, "also answer multicast probes")
	f.BoolVar(&fc.noWan, "no-wan", false, "do not serve through the public relays")
	f.IntVar(&fc.regionID, "derp-region", 0, "use this public relay region rather than the nearest")
	f.StringVar(&fc.derpMapURL, "derpmap-url", "", "fetch the public relay map from this URL, for a relay of one's own")
	f.StringVar(&fc.shell, "shell", "", "the shell for ordinary SSH sessions (pwsh or cmd on Windows)")
	f.BoolVar(&fc.verbose, "verbose", false, "print the tunnel's diagnostics too")
}

// anyChanged reports whether the user gave any option that decides how the
// agent runs. The data directory and the log verbosity do not.
func (fc *runFlagValues) anyChanged(cmd *cobra.Command) bool {
	for _, name := range []string{
		"name", "bind", "ssh-port", "relay-port", "lan-mode", "discover-port", "discovery", "multicast",
		"no-wan", "derp-region", "derpmap-url", "shell",
	} {
		if cmd.Flags().Changed(name) {
			return true
		}
	}
	return false
}

// resolve turns the flags into the options to run with, and remembers
// them. The flags' values are taken whole, not merged with what was
// remembered: the last explicit run says how the agent runs.
func (fc *runFlagValues) resolve() (runOptions, error) {
	o := defaultRunOptions()
	o.Name, o.Bind, o.Shell = fc.name, fc.bind, fc.shell
	o.SSHPort, o.RelayPort, o.DiscoverPort = fc.sshPort, fc.relayPort, fc.discoverPort
	o.Multicast, o.WAN, o.RegionID, o.DERPMapURL = fc.multicast, !fc.noWan, fc.regionID, fc.derpMapURL
	switch fc.lanMode {
	case "both":
	case "direct":
		o.RelayPort = portOff
	case "tunnel":
		o.SSHPort = portOff
	default:
		return o, usageErr("--lan-mode wants direct, both or tunnel, got %q", fc.lanMode)
	}
	switch fc.discovery {
	case "open":
		o.Discovery = discover.ModeOpen
	case "hidden":
		o.Discovery = discover.ModeHidden
	case "off":
		o.Discovery = discover.ModeOff
	default:
		return o, usageErr("--discovery wants open, hidden or off, got %q", fc.discovery)
	}
	for _, p := range []struct {
		name string
		n    int
	}{{"ssh-port", o.SSHPort}, {"relay-port", o.RelayPort}, {"discover-port", o.DiscoverPort}} {
		if p.n < portOff || p.n > 65535 {
			return o, usageErr("--%s wants a port from 0 to 65535, or -1 to turn the listener off; got %d", p.name, p.n)
		}
	}
	return o, nil
}
