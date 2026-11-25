package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"tailpaw/internal/client"
	"tailpaw/internal/protocol"
	"tailpaw/internal/registry"
)

// newLocalCmds are the commands that reach devices.
func newLocalCmds(st *state) []*cobra.Command {
	return []*cobra.Command{
		newDevicesCmd(st), newDiscoverCmd(st), newAddCmd(st), newRemoveCmd(st), newInfoCmd(st), newPingCmd(st),
		newExecCmd(st), newStartCmd(st), newTasksCmd(st), newOutputCmd(st), newKillCmd(st),
		newLsCmd(st), newCatCmd(st), newPutCmd(st), newGetCmd(st), newForwardCmd(st),
	}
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

// openClient opens the local tool's data.
func (st *state) openClient(timeout time.Duration) (*client.Client, error) {
	return client.Open(client.Config{DataDir: st.opts.clientDir(), DiscoverTimeout: timeout})
}

// emit prints a result as JSON, or through its human renderer.
func (st *state) emit(data any, human func(w io.Writer)) error {
	if st.json {
		return st.print(map[string]any{"ok": true, "data": data})
	}
	if human != nil {
		human(st.opts.stdout())
	}
	return nil
}

// failCmd prints an error for the user and keeps cobra from printing it twice.
func failCmd(st *state, err error) error {
	if err == nil || errors.Is(err, errSilent) {
		return errSilent
	}
	var ce *client.Error
	if !errors.As(err, &ce) {
		ce = client.AsError(err)
	}
	if st.json {
		st.print(map[string]any{"ok": false, "error": ce}) //nolint:errcheck // already failing
		return errSilent
	}
	msg := "tailpaw: " + ce.Message
	if ce.Hint != "" {
		msg += "\n" + ce.Hint
	}
	fmt.Fprintln(st.opts.stderr(), msg)
	return errSilent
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
		return "", errors.New("which device? name it, or pass --device")
	}
}

// withDevice opens a session, runs f, and closes the session.
func (st *state) withDevice(cmd *cobra.Command, c *client.Client, name string, f func(s *client.Session) error) error {
	s, err := c.Connect(cmd.Context(), name, client.ConnectOptions{})
	if err != nil {
		return failCmd(st, err)
	}
	defer s.Close()
	return f(s)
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

// printDeviceInfo renders a device's description for a person.
func printDeviceInfo(w io.Writer, info protocol.DeviceInfo) {
	fmt.Fprintf(w, "%s: %s/%s, agent %s\n", info.Name, info.OS, info.Arch, info.Version)
	fmt.Fprintf(w, "  host key:  %s\n", info.HostKey)
	fmt.Fprintf(w, "  shells:    %s (also: %s)\n", info.Shells.Default, strings.Join(info.Shells.Available, ", "))
	fmt.Fprintf(w, "  user:      %s at %s\n", info.User, info.Home)
	fmt.Fprintf(w, "  LAN mode:  %s, ssh port %d\n", info.LAN.LANMode, info.LAN.SSHPort)
	fmt.Fprintf(w, "  limits:    %d tasks at once, default timeout %s\n",
		info.Limits.MaxRunning, time.Duration(info.Limits.DefaultTimeoutS*float64(time.Second)).Round(time.Second))
}

func newDevicesCmd(st *state) *cobra.Command {
	return &cobra.Command{
		Use:   "devices",
		Short: "List paired devices",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			devices := c.Devices()
			return st.emit(devices, func(w io.Writer) {
				if len(devices) == 0 {
					fmt.Fprintln(w, "No device is paired yet. Pair one with `tailpaw add`.")
					return
				}
				for _, d := range devices {
					lan := strings.Join(d.LANIPs, ",")
					if lan == "" {
						lan = "-"
					}
					path := string(d.LastPath)
					if path == "" {
						path = "-"
					}
					fmt.Fprintf(w, "%-16s via %-10s LAN %-15s ssh port %-5d last contact %s\n",
						d.Name, path, lan, d.SSHPort, timeAgo(d.LastOK))
				}
			})
		},
	}
}

func newDiscoverCmd(st *state) *cobra.Command {
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:   "discover",
		Short: "Find agents on this LAN",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := st.openClient(timeout)
			if err != nil {
				return failCmd(st, err)
			}
			found, err := c.Discover(cmd.Context())
			if err != nil {
				return failCmd(st, err)
			}
			return st.emit(found, func(w io.Writer) {
				if len(found) == 0 {
					fmt.Fprintln(w, "No agent found on this LAN. Is the agent running (`tailpaw agent run`), and is UDP 47474 let through?")
					return
				}
				sort.Slice(found, func(i, j int) bool { return found[i].Device.Name < found[j].Device.Name })
				for _, f := range found {
					state := "not paired"
					if f.PairedAs != "" {
						state = "paired as " + f.PairedAs
					}
					if f.Device.Pairing && f.PairedAs == "" {
						state += ", accepting pairings"
					}
					fmt.Fprintf(w, "%-16s %-8s %-15s ssh port %-5d %s\n",
						f.Device.Name, f.Device.OS, f.Source.Addr(), f.Device.SSH, state)
				}
			})
		},
	}
	cmd.Flags().DurationVar(&timeout, "timeout", 0, "how long to listen for answers (default 1.5s)")
	return cmd
}

func newAddCmd(st *state) *cobra.Command {
	var (
		lan, fromStdin bool
		code, name     string
		pick           string
	)
	cmd := &cobra.Command{
		Use:   "add [pairing string | --lan | --stdin]",
		Short: "Pair a device",
		Long: "Pair a device, so that this tool can reach it afterwards.\n\n" +
			"With the pairing string the device prints (or encodes in its QR code):\n" +
			"  tailpaw add 'tailpaw://v1?…'   or   tailpaw add --stdin\n" +
			"The string is a credential. Pasting it on the command line puts it in the\n" +
			"shell history, so --stdin is the safer form.\n\n" +
			"On the LAN: tailpaw add --lan. It finds the agents that are accepting\n" +
			"pairings and asks for the code `tailpaw agent pair` showed on the device.\n" +
			"Before typing the code, check that the key printed here is the one the\n" +
			"device shows.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			if lan {
				return st.addLAN(cmd, c, pick, code, name)
			}
			var pairingString string
			switch {
			case len(args) == 1:
				pairingString = args[0]
			default:
				if !fromStdin {
					fmt.Fprint(st.opts.stdout(), "Paste the pairing string, then press Enter:\n")
				}
				line, err := bufio.NewReader(os.Stdin).ReadString('\n')
				if err != nil && strings.TrimSpace(line) == "" {
					return failCmd(st, errors.New("no pairing string was given"))
				}
				pairingString = strings.TrimSpace(line)
			}
			d, err := c.AddDevice(pairingString)
			if err != nil {
				return failCmd(st, err)
			}
			return st.emit(d, func(w io.Writer) {
				fmt.Fprintf(w, "Paired %q. Check that it is reachable with `tailpaw info %s`.\n", d.Name, d.Name)
			})
		},
	}
	f := cmd.Flags()
	f.BoolVar(&lan, "lan", false, "pair an agent found on this LAN with a pairing code")
	f.BoolVar(&fromStdin, "stdin", false, "read the pairing string from standard input")
	f.StringVar(&code, "code", "", "with --lan: the pairing code (asked for when omitted)")
	f.StringVar(&name, "name", "", "what the device calls this tool (default: this computer's name)")
	f.StringVar(&pick, "device", "", "with --lan: the name or id of the agent to pair with")
	return cmd
}

// addLAN pairs with an agent on the LAN.
func (st *state) addLAN(cmd *cobra.Command, c *client.Client, pick, code, name string) error {
	found, err := c.Discover(cmd.Context())
	if err != nil {
		return failCmd(st, err)
	}
	var open []client.Discovered
	for _, f := range found {
		if !f.Device.Pairing {
			continue
		}
		if pick == "" || f.Device.Name == pick || f.Device.ID == pick {
			open = append(open, f)
		}
	}
	if len(open) == 0 {
		return failCmd(st, errors.New("no agent on this LAN is accepting pairings; run `tailpaw agent pair` on the device"))
	}
	if len(open) > 1 {
		var names []string
		for _, f := range open {
			names = append(names, f.Device.Name)
		}
		return failCmd(st, fmt.Errorf("several agents accept pairings (%s); choose one with --device", strings.Join(names, ", ")))
	}
	target := open[0]
	out := st.opts.stdout()
	fmt.Fprintf(out, "Device %q at %s shows this key:\n  %s\n", target.Device.Name, target.Source.Addr(), target.Device.HK)
	if code == "" {
		fmt.Fprint(out, "Pairing code: ")
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && strings.TrimSpace(line) == "" {
			return failCmd(st, errors.New("no pairing code was given"))
		}
		code = strings.TrimSpace(line)
	}
	d, err := c.PairLAN(cmd.Context(), target, code, name)
	if err != nil {
		return failCmd(st, err)
	}
	return st.emit(d, func(w io.Writer) {
		fmt.Fprintf(w, "Paired %q. Try `tailpaw info %s`.\n", d.Name, d.Name)
	})
}

func newRemoveCmd(st *state) *cobra.Command {
	return &cobra.Command{
		Use:   "remove <device>",
		Short: "Forget a paired device",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			if err := c.RemoveDevice(args[0]); err != nil {
				return failCmd(st, err)
			}
			return st.emit(map[string]string{"removed": args[0]}, func(w io.Writer) {
				fmt.Fprintf(w, "Forgot %q. The device still knows this tool's key; revoke it there with `tailpaw agent revoke`.\n", args[0])
			})
		},
	}
}

func newInfoCmd(st *state) *cobra.Command {
	var flag string
	cmd := &cobra.Command{
		Use:   "info [device]",
		Short: "Describe a device: platform, shells, limits, reachability",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			name, err := st.deviceName(c, args, flag)
			if err != nil {
				return failCmd(st, err)
			}
			var info protocol.DeviceInfo
			err = st.withDevice(cmd, c, name, func(s *client.Session) error {
				var err error
				info, err = s.Info(cmd.Context())
				return err
			})
			if err != nil {
				return failCmd(st, err)
			}
			return st.emit(info, func(w io.Writer) { printDeviceInfo(w, info) })
		},
	}
	cmd.Flags().StringVarP(&flag, "device", "d", "", "the device, when not given as an argument")
	return cmd
}

func newPingCmd(st *state) *cobra.Command {
	var flag string
	cmd := &cobra.Command{
		Use:   "ping [device]",
		Short: "Check that a device is reachable",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			name, err := st.deviceName(c, args, flag)
			if err != nil {
				return failCmd(st, err)
			}
			var rtt time.Duration
			var path registry.Path
			err = st.withDevice(cmd, c, name, func(s *client.Session) error {
				rtt, path = s.RTT(), s.Path()
				return nil
			})
			if err != nil {
				return failCmd(st, err)
			}
			data := map[string]any{"device": name, "path": path, "rtt_ms": rtt.Milliseconds()}
			return st.emit(data, func(w io.Writer) {
				fmt.Fprintf(w, "%s reachable over %s in %s.\n", name, path, rtt.Round(time.Millisecond))
			})
		},
	}
	cmd.Flags().StringVarP(&flag, "device", "d", "", "the device, when not given as an argument")
	return cmd
}
