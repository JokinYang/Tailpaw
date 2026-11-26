// Package cli is the tailpaw command line: `tailpaw agent …` for the device
// side, and the commands an AI agent or a person uses to reach devices.
//
// Every command that reaches a device prints its result the same two ways:
// for a person, as text meant to be read; with --json, as one JSON object,
// `{"ok":true,"data":…}` or `{"ok":false,"error":{"code",…}}`. The JSON is
// the contract with programs and AI agents: the error's code is stable,
// and its hint says what to do next.
//
// Two things are never printed, in either form: the tailcat addresses
// that carry a device's pre-shared key, and a pairing string, once it has
// been stored. They are credentials.
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"tailpaw/internal/agent"
	"tailpaw/internal/agentinstall"
	"tailpaw/internal/client"
	"tailpaw/internal/discover"
	"tailpaw/internal/protocol"
	"tailpaw/internal/registry"
)

// flagSetter is where a command registers its flags.
type flagSetter = *pflag.FlagSet

// dataError is a failure that has something to show with it, such as the
// report of an install that stopped half way.
type dataError struct {
	err  error
	data map[string]any
}

func (e *dataError) Error() string { return e.err.Error() }
func (e *dataError) Unwrap() error { return e.err }

// Options configure the command line.
type Options struct {
	Version string
	// Stdout and Stderr are where output goes. Nil means os.Stdout and
	// os.Stderr.
	Stdout, Stderr io.Writer
	// Stdin is where a command reads a pairing string, or a person's
	// answer, from. Nil means os.Stdin.
	Stdin io.Reader
	// Terminal reports whether a person is there to be asked something.
	// Nil asks the operating system about standard input.
	Terminal func() bool
	// AgentDir returns where the agent keeps its data. Nil means the
	// user's configuration directory plus "tailpaw/agent".
	AgentDir func() string
	// ClientDir returns where the local tool keeps its data: the device
	// registry and the SSH key. Nil means the user's configuration
	// directory plus "tailpaw".
	ClientDir func() string
	// DiscoverPort is the UDP port devices answer discovery probes on.
	// Zero means the usual one; tests set it, to a device they started
	// on a port of its own.
	DiscoverPort int
	// Probe looks for devices on the LAN in place of the prober. Tests
	// use it to have a device answer as it would from several addresses.
	Probe func(ctx context.Context, keyFP [32]byte, hints []string) ([]discover.Result, error)
	// DiscoverInterfaces lists the network interfaces a discovery probes
	// from; nil means all of them. Tests name the loopback alone, for the
	// reasons client.Config gives.
	DiscoverInterfaces func() ([]net.Interface, error)
	// ServiceRegistered reports whether the agent is installed as a system
	// service on this machine. `tailpaw agent start` asks, since a service
	// is started through its manager and not as one more process. Nil asks
	// the system; tests answer for it.
	ServiceRegistered func() bool
}

// Execute runs the command line and returns what to exit with; see ExitCode.
//
// Whatever goes wrong is reported once, here or by the command that saw
// it: with --json that includes a command line cobra itself refused, an
// unknown flag or command, which never reaches a command.
func Execute(ctx context.Context, opts Options, args []string) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	st := &state{opts: opts, json: slices.Contains(args, "--json")}
	root := newRoot(st)
	root.SetArgs(args)
	root.SetOut(opts.stdout())
	root.SetErr(opts.stderr())
	err := root.ExecuteContext(ctx)
	var status ExitError
	if err != nil && !errors.Is(err, errSilent) && !errors.As(err, &status) {
		err = usageErr("%v", err) // what cobra refused: not a command's exit status
	}
	return failCmd(st, err)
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

func (o Options) stdin() io.Reader {
	if o.Stdin != nil {
		return o.Stdin
	}
	return os.Stdin
}

// homeEnv redirects both data directories at once, for a device that runs
// the agent and the local tool side by side, and for tests: the agent
// keeps its data under it, in "agent", and the local tool in it.
const homeEnv = "TAILPAW_HOME"

func (o Options) agentDir() string {
	if o.AgentDir != nil {
		return o.AgentDir()
	}
	if home := os.Getenv(homeEnv); home != "" {
		return filepath.Join(home, "agent")
	}
	return filepath.Join(userConfigDir(), "tailpaw", "agent")
}

func (o Options) clientDir() string {
	if o.ClientDir != nil {
		return o.ClientDir()
	}
	if home := os.Getenv(homeEnv); home != "" {
		return home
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
	// pathFlags, offline and noDiscover are the route flags as given;
	// paths is what --path comes to. multicast is the --multicast flag.
	pathFlags  []string
	offline    bool
	noDiscover bool
	multicast  bool
	paths      []registry.Path
	// verbose is how many times -v was given: once says how devices are
	// looked for and reached, twice adds the tunnel's own diagnostics.
	verbose int
	// logMu has what the tool reports of itself on stderr written one
	// writer at a time. The routes of a connection report from goroutines
	// of their own, and a route that lost goes on reporting after the
	// command is done.
	logMu sync.Mutex
}

// logf and debugf are what the local tool reports of itself, to stderr: a
// --json result stays the only thing on stdout.
func (st *state) logf(format string, args ...any) {
	if st.verbose >= 1 {
		st.stderrLine(format, args...)
	}
}

func (st *state) debugf(format string, args ...any) {
	if st.verbose >= 2 {
		st.stderrLine(format, args...)
	}
}

// stderrLine writes one line to stderr, one writer at a time. Whoever gave
// Options.Stderr may have given a writer that is not safe for more than one
// goroutine at once, and the tunnel and the routes of a connection all
// report from their own.
func (st *state) stderrLine(format string, args ...any) {
	st.logMu.Lock()
	defer st.logMu.Unlock()
	fmt.Fprintf(st.opts.stderr(), format+"\n", args...)
}

// interactive reports whether a person can be asked something: standard
// input is a terminal. A command run by a program is not, and must not
// wait for an answer that nobody will type.
func (st *state) interactive() bool {
	if st.opts.Terminal != nil {
		return st.opts.Terminal()
	}
	return isTerminal(os.Stdin)
}

// NewRoot builds the command tree over opts.
func NewRoot(opts Options) *cobra.Command {
	if opts.ServiceRegistered == nil {
		opts.ServiceRegistered = agentinstall.ServiceRegistered
	}
	return newRoot(&state{opts: opts})
}

func newRoot(st *state) *cobra.Command {
	root := &cobra.Command{
		Use:   "tailpaw",
		Short: "Let an AI agent debug software on remote devices",
		Long: "Tailpaw lets an AI agent run commands, read files and forward ports on a\n" +
			"remote device over SSH, reached directly on the LAN or through a tailcat\n" +
			"tunnel. One binary, two roles: `tailpaw agent …` runs on the device,\n" +
			"everything else runs where the agent is.",
		Version:       st.opts.Version,
		SilenceUsage:  true, // the command has said what went wrong.
		SilenceErrors: true,
	}
	f := root.PersistentFlags()
	f.BoolVar(&st.json, "json", false, "print results as JSON, for programs")
	f.CountVarP(&st.verbose, "verbose", "v", "say how a device is looked for and reached: with -v, the LAN discovery and the routes tried; with -vv, the tunnel's own diagnostics too")
	f.StringSliceVar(&st.pathFlags, "path", nil,
		"reach devices only over these routes: lan-direct, tunnel-lan, tunnel-wan (repeatable or comma-separated)")
	f.BoolVar(&st.offline, "offline", false, "do not use the public relay, for a LAN with no internet access")
	f.BoolVar(&st.noDiscover, "no-discover", false, "do not probe the LAN for where a device is")
	f.BoolVar(&st.multicast, "multicast", false, "also send discovery probes to the multicast group 239.255.47.47, for a network where broadcast does not get through; an agent answers them when it runs with --multicast")
	root.PersistentPreRunE = st.parseRoutes
	root.SetVersionTemplate("tailpaw {{.Version}} {{.GoVersion}}\n")

	root.AddCommand(newLocalCmds(st)...)
	root.AddCommand(newVersionCmd(st), newAgentCmd(st))
	return root
}

// routeNames maps what --path accepts to a route.
var routeNames = map[string]registry.Path{
	"auto":       "",
	"lan":        registry.PathLANDirect,
	"lan-direct": registry.PathLANDirect,
	"direct":     registry.PathLANDirect,
	"tunnel-lan": registry.PathTunnelLAN,
	"lan-tunnel": registry.PathTunnelLAN,
	"tunnel-wan": registry.PathTunnelWAN,
	"wan":        registry.PathTunnelWAN,
	"tunnel":     registry.PathTunnelWAN,
}

// parseRoutes turns the --path flags into routes.
func (st *state) parseRoutes(*cobra.Command, []string) error {
	for _, group := range st.pathFlags {
		for _, name := range strings.Split(group, ",") {
			name = strings.ToLower(strings.TrimSpace(name))
			p, ok := routeNames[name]
			switch {
			case name == "":
				continue
			case !ok:
				return usageErr("unknown route %q in --path; want lan-direct, tunnel-lan or tunnel-wan", name)
			case p != "" && !slices.Contains(st.paths, p):
				st.paths = append(st.paths, p)
			}
		}
	}
	return nil
}

// connect is how the commands of this invocation reach devices.
func (st *state) connect() client.ConnectOptions {
	return client.ConnectOptions{Paths: st.paths, Offline: st.offline, NoDiscover: st.noDiscover}
}

// print writes v as indented JSON, the shape of every --json result.
func (st *state) print(v any) error {
	enc := json.NewEncoder(st.opts.stdout())
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// emit prints a result as JSON, or through its human renderer.
func (st *state) emit(data any, human func(io.Writer)) error {
	if st.json {
		return st.print(map[string]any{"ok": true, "data": data})
	}
	if human != nil {
		human(st.opts.stdout())
	}
	return nil
}

// failCmd prints an error for the user and keeps cobra from printing it
// twice. What it returns makes the process exit with 1, or with a
// command's own status when the error carries one.
func failCmd(st *state, err error) error {
	if err == nil {
		return nil // success, and the exit status says so
	}
	if errors.Is(err, errSilent) {
		return errSilent
	}
	var ee ExitError
	if errors.As(err, &ee) {
		return err // the command has said what it has to say
	}
	var ue usageError
	if errors.As(err, &ue) {
		if st.json {
			st.print(map[string]any{"ok": false, "error": client.Error{Code: client.ErrInvalid, Message: ue.msg, Retryable: false}}) //nolint:errcheck // already failing
			return errSilent
		}
		fmt.Fprintln(st.opts.stderr(), "tailpaw: "+ue.msg)
		return errSilent
	}
	ce := client.AsError(err)
	if st.json {
		var extra map[string]any
		var de *dataError
		if errors.As(err, &de) {
			extra = de.data
		}
		out := map[string]any{"ok": false, "error": ce}
		for k, v := range extra {
			out[k] = v
		}
		st.print(out) //nolint:errcheck // already failing
		return errSilent
	}
	fmt.Fprintln(st.opts.stderr(), "tailpaw: "+sentence(ce.Message)+".")
	if ce.Hint != "" {
		fmt.Fprintln(st.opts.stderr(), ce.Hint)
	}
	return errSilent
}

// sentence capitalizes s for the start of a line.
func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// ExitError carries a command's own exit status out of the command line.
type ExitError struct{ Code int }

func (e ExitError) Error() string { return fmt.Sprintf("exit status %d", e.Code) }

// ExitCode is the status a process should exit with after err.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee ExitError
	if errors.As(err, &ee) {
		return ee.Code
	}
	return 1
}

// usageError says how a command should have been called.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usageErr(format string, args ...any) error {
	return usageError{msg: fmt.Sprintf(format, args...)}
}

// openClient opens the local tool's data.
func (st *state) openClient(discoverTimeout time.Duration) (*client.Client, error) {
	return client.Open(client.Config{
		DataDir: st.opts.clientDir(), DiscoverTimeout: discoverTimeout, DiscoverPort: st.opts.DiscoverPort, DiscoverMulticast: st.multicast,
		DiscoverInterfaces: st.opts.DiscoverInterfaces,
		Probe:              st.opts.Probe, Logf: st.logf, Debugf: st.debugf,
	})
}

// deviceName settles which device a command is about: the positional
// argument, the --device flag, or the only paired device.
func (st *state) deviceName(c *client.Client, args []string, flag string) (string, error) {
	if len(args) > 0 && args[0] != "" {
		return args[0], nil
	}
	if flag != "" {
		return flag, nil
	}
	switch devices := c.Devices(); len(devices) {
	case 0:
		return "", errors.New("no device is paired yet; run `tailpaw add`")
	case 1:
		return devices[0].Name, nil
	default:
		names := make([]string, 0, len(devices))
		for _, d := range devices {
			names = append(names, d.Name)
		}
		return "", fmt.Errorf("which device? name it as an argument or with --device; paired: %s", strings.Join(names, ", "))
	}
}

// withDevice opens a session, runs f, and closes the session.
func (st *state) withDevice(cmd *cobra.Command, c *client.Client, name string, f func(s *client.Session) error) error {
	s, err := c.Connect(cmd.Context(), name, st.connect())
	if err != nil {
		return failCmd(st, err)
	}
	defer s.Close()
	return failCmd(st, f(s))
}

// readLine reads one line of input, from a person or a pipe.
func (st *state) readLine() (string, error) {
	line, err := bufio.NewReader(st.opts.stdin()).ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// prompt prints a question and reads the answer. It fails when nobody is
// there to answer rather than wait forever.
func (st *state) prompt(question string) (string, error) {
	if !st.interactive() {
		return "", errors.New("there is nobody to answer: standard input is not a terminal")
	}
	fmt.Fprint(st.opts.stdout(), question)
	return st.readLine()
}

// timeAgo is a short human reading of a time.
func timeAgo(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return t.Local().Format("2006-01-02")
	}
}

// since is a short reading of how long ago t was; "-" for a zero time.
func since(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm%02d", int(d.Minutes()), int(d.Seconds())%60)
	default:
		return fmt.Sprintf("%dh%02d", int(d.Hours()), int(d.Minutes())%60)
	}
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

// redact shortens a secret so a status line does not carry it whole.
func redact(s string) string {
	if len(s) <= 12 {
		return s + "…"
	}
	return s[:12] + "…"
}

// dataDir is the agent's data directory as its commands take it: the
// flag's value, or the default.
func (st *state) dataDir(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return st.opts.agentDir()
}

// control connects to the agent that runs with this data directory.
func (st *state) control(dataDir string) (*protocol.Conn, func(), error) {
	conn, err := agent.DialControl(st.dataDir(dataDir))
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
