package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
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
		newExecCmd(st), newStartCmd(st), newTasksCmd(st), newOutputCmd(st), newWriteCmd(st), newKillCmd(st),
		newLsCmd(st), newCatCmd(st), newPutCmd(st), newGetCmd(st), newForwardCmd(st), newSSHCmd(st), newMCPCmd(st),
	}
}

// withNamedDevice settles which device a command is about, opens a
// session to it, runs f and closes the session. It is the body of every
// command that does one thing to one device.
func (st *state) withNamedDevice(cmd *cobra.Command, args []string, flag string, f func(c *client.Client, s *client.Session) error) error {
	c, err := st.openClient(0)
	if err != nil {
		return failCmd(st, err)
	}
	name, err := st.deviceName(c, args, flag)
	if err != nil {
		return failCmd(st, err)
	}
	s, err := c.Connect(cmd.Context(), name, st.connect())
	if err != nil {
		return failCmd(st, err)
	}
	defer s.Close()
	return failCmd(st, f(c, s))
}

func newDevicesCmd(st *state) *cobra.Command {
	return &cobra.Command{
		Use:   "devices",
		Short: "List the paired devices",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			devices := c.DeviceViews()
			return failCmd(st, st.emit(devices, func(w io.Writer) {
				if len(devices) == 0 {
					fmt.Fprintln(w, "No device is paired yet. Pair one with `tailpaw add`.")
					return
				}
				fmt.Fprintf(w, "%-16s %-12s %-24s %-9s %-11s %s\n", "DEVICE", "LAST ROUTE", "LAN ADDRESSES", "SSH PORT", "REACHABLE", "LAST CONTACT")
				for _, d := range devices {
					lan := strings.Join(d.LANIPs, ",")
					if lan == "" {
						lan = "-"
					}
					path := string(d.LastPath)
					if path == "" {
						path = "-"
					}
					where := "on its LAN"
					if d.PublicRelay {
						where = "anywhere"
					}
					fmt.Fprintf(w, "%-16s %-12s %-24s %-9d %-11s %s\n", d.Name, path, lan, d.SSHPort, where, timeAgo(d.LastOK))
				}
				fmt.Fprintln(w, "\nA device is reached by whichever route answers first; LAST ROUTE is the one that did.")
			}))
		},
	}
}

func newDiscoverCmd(st *state) *cobra.Command {
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:   "discover",
		Short: "Find devices on this LAN",
		Long: "Find Tailpaw devices on this network by asking, and say which of them this tool is\n" +
			"paired with. A device that is accepting pairings can be paired here and now with\n" +
			"`tailpaw add --lan`. Broadcasts reach one network only; beyond it, this finds the\n" +
			"devices it is paired with at the addresses it remembers.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := st.openClient(timeout)
			if err != nil {
				return failCmd(st, err)
			}
			// One entry for each device, in --json as on the screen: a
			// device answers from each of its addresses, and one with
			// several connections is one device.
			heard, err := c.DiscoverHeard(cmd.Context())
			if err != nil {
				return failCmd(st, err)
			}
			return failCmd(st, st.emit(heard, func(w io.Writer) {
				if len(heard) == 0 {
					fmt.Fprintln(w, "No device answered. Is the agent running on it (`tailpaw agent run`), and is UDP 47474 let through?")
					return
				}
				// One line per device. Where each answered says where it
				// is, not how many devices there are.
				for _, h := range heard {
					f := h.Device
					state := "not paired"
					if h.PairedAs != "" {
						state = "paired"
					}
					if f.Pairing && h.PairedAs == "" {
						state += ", accepting pairings"
					}
					// A device that serves SSH through its relay alone
					// announces no port for reaching it directly.
					reach := fmt.Sprintf("ssh port %d", f.SSH)
					if f.SSH == 0 {
						reach = "through its relay only"
					}
					fmt.Fprintf(w, "%-16s %-8s %-52s %-22s %s\n",
						f.Name, f.OS, strings.Join(hostsOf(h.Answers), ", "), reach, state)
				}
				for _, h := range heard {
					if f := h.Device; f.Pairing && h.PairedAs == "" {
						fmt.Fprintf(w, "\nPair with %s: `tailpaw add --lan --device %s`.\n", f.Name, f.Name)
						break
					}
				}
			}))
		},
	}
	durationFlag(cmd.Flags(), &timeout, "timeout", 0, "how long to listen for answers (a number is seconds; default 1.5s)")
	return cmd
}

func newAddCmd(st *state) *cobra.Command {
	var (
		lan, fromStdin, noCheck bool
		code, name, pick        string
	)
	cmd := &cobra.Command{
		Use:   "add [pairing string | --lan]",
		Short: "Pair a device",
		Long: "Pair a device, so that this tool can reach it afterwards.\n\n" +
			"From anywhere, with the pairing string the device shows in `tailpaw agent pair`\n" +
			"(also as a QR code there):\n\n" +
			"  tailpaw add 'tailpaw://v1?…'    or    tailpaw add --stdin\n\n" +
			"The string is a credential: whoever holds it can reach the device. On the\n" +
			"command line it lands in the shell history, so --stdin is the safer form.\n\n" +
			"On the device's own LAN, without a pairing string:\n\n" +
			"  tailpaw add --lan\n\n" +
			"It finds the devices that are accepting pairings and asks for the code\n" +
			"`tailpaw agent pair` showed on the device. This tool prints its key here; the\n" +
			"device shows the same key. Compare the two, and approve it on the device only\n" +
			"when they match.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			var d registry.Device
			switch {
			case lan:
				if d, err = st.addLAN(cmd, c, pick, code, name); err != nil {
					return failCmd(st, err)
				}
			case len(args) == 1:
				if d, err = c.AddDevice(args[0]); err != nil {
					return failCmd(st, err)
				}
			default:
				if !fromStdin && !st.interactive() {
					return failCmd(st, errors.New("give the pairing string as an argument, or through --stdin"))
				}
				if !fromStdin {
					fmt.Fprint(st.opts.stdout(), "Paste the pairing string, then press Enter:\n")
				}
				line, err := st.readLine()
				if err != nil {
					return failCmd(st, errors.New("no pairing string was given"))
				}
				if d, err = c.AddDevice(line); err != nil {
					return failCmd(st, err)
				}
			}
			if noCheck {
				return failCmd(st, st.emit(client.View(d), func(w io.Writer) {
					fmt.Fprintf(w, "Paired %q.\n", d.Name)
				}))
			}
			reach := st.reachable(cmd, c, d.Name)
			// A device gives a name to one client. Asking for one another
			// key has, as this tool does when it lost its key and starts
			// over, it is enrolled under "name-2": said, since the device
			// lists it so.
			called := ""
			if lan && reach.PairedAs != "" && reach.PairedAs != askedName(c, name) {
				called = fmt.Sprintf("The device calls this computer %q, since it already has a client called %q.\n", reach.PairedAs, askedName(c, name))
			}
			return failCmd(st, st.emit(reach, func(w io.Writer) {
				fmt.Fprintf(w, "Paired %q. ", d.Name)
				switch {
				case reach.Reachable:
					fmt.Fprintf(w, "It answers over %s: try `tailpaw info %s`.\n", reach.Route, d.Name)
					fmt.Fprint(w, called)
				case reach.ReachError != "":
					fmt.Fprintf(w, "It does not answer yet: %s.\n", reach.ReachError)
					if reach.ReachHint != "" {
						fmt.Fprintf(w, "%s\n", reach.ReachHint)
					}
				default:
					fmt.Fprintf(w, "Check that it is reachable with `tailpaw info %s`.\n", d.Name)
				}
			}))
		},
	}
	f := cmd.Flags()
	f.BoolVar(&lan, "lan", false, "pair a device found on this LAN with its pairing code")
	f.BoolVar(&fromStdin, "stdin", false, "read the pairing string from standard input")
	f.BoolVar(&noCheck, "no-check", false, "do not try to reach the device after pairing")
	f.StringVar(&code, "code", "", "with --lan: the pairing code (asked for when omitted)")
	f.StringVar(&name, "name", "", "with --lan: what the device calls this tool (default: this computer's name)")
	f.StringVarP(&pick, "device", "d", "", "with --lan: the name or id of the device to pair with")
	return cmd
}

// reach is what came of trying to reach a device right after pairing it.
type reach struct {
	client.DeviceView
	// Reachable says the device answered at once. One that did not is
	// still paired: it may simply be off, or on another network.
	Reachable  bool   `json:"reachable"`
	Route      string `json:"route,omitempty"`
	ReachError string `json:"reach_error,omitempty"`
	ReachHint  string `json:"reach_hint,omitempty"`
	// LocalKey is the fingerprint of this computer's key. A device shows
	// it to its operator when asked to pair, who is to let the key in only
	// if it is the one the person at the other computer sees.
	LocalKey string `json:"local_key"`
	// PairedAs is what the device calls this computer: the name asked for,
	// unless the device has given it to another key already.
	PairedAs string `json:"paired_as,omitempty"`
}

// askedName is what the device was asked to call this tool by `add --lan`:
// the --name given, or this computer's name.
func askedName(c *client.Client, name string) string {
	if name != "" {
		return name
	}
	return c.Name()
}

// reachable tries to reach a device once, briefly: long enough to say how
// it answers when it is up, and not as long as a tunnel's whole budget
// when it is not.
func (st *state) reachable(cmd *cobra.Command, c *client.Client, name string) reach {
	r := reach{DeviceView: client.View(mustDevice(c, name)), LocalKey: c.Fingerprint()}
	ctx, cancel := context.WithTimeout(cmd.Context(), 8*time.Second)
	defer cancel()
	s, err := c.Connect(ctx, name, st.connect())
	if err != nil {
		if e := client.AsError(err); e != nil {
			r.ReachError, r.ReachHint = e.Message, e.Hint
		}
		return r
	}
	defer s.Close() //nolint:errcheck // done with it
	r.Reachable, r.Route = true, string(s.Path())
	if info, err := s.Info(ctx); err == nil {
		r.PairedAs = info.PairedAs
	}
	return r
}

// mustDevice is the registry's entry for a device that was just stored.
func mustDevice(c *client.Client, name string) registry.Device {
	d, _ := c.Device(name)
	return d
}

// addLAN pairs with a device on this LAN.
func (st *state) addLAN(cmd *cobra.Command, c *client.Client, pick, code, name string) (registry.Device, error) {
	// This computer's key is what the device will show its operator; the
	// person here compares the two before the key is approved there. The
	// result says it in --json mode too (LocalKey), where the lines would
	// not be one JSON object.
	if !st.json {
		fmt.Fprintf(st.opts.stdout(), "This computer's key: %s\n", c.Fingerprint())
		fmt.Fprintf(st.opts.stdout(), "The device shows the same key when it is asked. Approve it there only if the two match.\n\n")
	}
	found, err := c.DiscoverHeard(cmd.Context())
	if err != nil {
		return registry.Device{}, err
	}
	// A device answers from each of its addresses, so what was found is
	// one device, with all of them: one with several network connections
	// is one device.
	var open, silent []client.Heard
	for _, h := range found {
		if h.PairedAs != "" {
			continue // already paired with this one
		}
		if !h.Device.Pairing {
			silent = append(silent, h)
			continue
		}
		if pick == "" || h.Device.Name == pick || h.Device.ID == pick {
			open = append(open, h)
		}
	}
	// What went wrong is said with a stable code, since it is `tailpaw
	// add --lan` that an agent runs after being told to pair.
	names := func(hs []client.Heard) string {
		out := make([]string, 0, len(hs))
		for _, h := range hs {
			out = append(out, h.Device.Name)
		}
		return strings.Join(out, ", ")
	}
	switch {
	case pick != "" && len(open) == 0 && len(silent) > 0:
		return registry.Device{}, &client.Error{Code: client.ErrPairingRequired,
			Message: fmt.Sprintf("%s is found on this LAN but is not accepting pairings", names(silent)),
			Hint:    "on the device, run `tailpaw agent pair`, then try again"}
	case pick != "" && len(open) == 0:
		return registry.Device{}, &client.Error{Code: client.ErrUnreachable, Retryable: true,
			Message: fmt.Sprintf("no device named %q is answering on this LAN", pick),
			Hint:    "is the device on, with `tailpaw agent run` on it?"}
	case len(open) == 0 && len(silent) > 0:
		return registry.Device{}, &client.Error{Code: client.ErrPairingRequired,
			Message: fmt.Sprintf("the devices found here (%s) are not accepting pairings", names(silent)),
			Hint:    "on the device, run `tailpaw agent pair`, then try again"}
	case len(open) == 0:
		return registry.Device{}, &client.Error{Code: client.ErrUnreachable, Retryable: true,
			Message: "no device answered on this LAN",
			Hint:    "on the device, run `tailpaw agent run`, then `tailpaw agent pair`"}
	case len(open) > 1:
		return registry.Device{}, usageErr("several devices are accepting pairings (%s); choose one with --device", names(open))
	}
	target := open[0]
	heard := hostsOf(target.Answers)
	// For a person, the device is named before anything is asked of them:
	// the code is typed for this device and no other, and the question
	// came with nothing said about which. The line says where the device
	// was heard, fastest first.
	prompted := false
	if code == "" {
		if !st.json {
			printAt(st.opts.stdout(), target.Device.Name, heard)
		}
		prompted = true
		var err error
		if code, err = st.prompt("Pairing code (shown by `tailpaw agent pair` on the device): "); err != nil {
			return registry.Device{}, usageErr("give the pairing code with --code, or run in a terminal to be asked for it")
		}
	}
	d, err := c.PairLANAt(cmd.Context(), target.Answers, code, name)
	if err == nil && !st.json && !prompted {
		// The code came with the command, so nothing was said yet. What
		// is: where it was paired, the registry entry's first address now,
		// and where else the device answered.
		at := heard
		if len(d.LANIPs) > 0 {
			at = append([]string{d.LANIPs[0]}, without(heard, d.LANIPs[0])...)
		}
		printAt(st.opts.stdout(), d.Name, at)
	}
	return d, err
}

// printAt names a device and where it was on the LAN: at the first of
// these places, and also at the rest.
func printAt(w io.Writer, name string, at []string) {
	also := ""
	if len(at) > 1 {
		also = fmt.Sprintf(" (also at %s)", strings.Join(at[1:], ", "))
	}
	fmt.Fprintf(w, "Device %q at %s%s:\n", name, at[0], also)
}

// hostsOf is the addresses of some answers, without their ports.
func hostsOf(answers []client.Discovered) []string {
	hosts := make([]string, len(answers))
	for i, a := range answers {
		hosts[i] = a.Source.Addr().String()
	}
	return hosts
}

// without is list with every occurrence of s left out.
func without(list []string, s string) []string {
	return slices.DeleteFunc(slices.Clone(list), func(v string) bool { return v == s })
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
			return failCmd(st, st.emit(map[string]string{"removed": args[0]}, func(w io.Writer) {
				fmt.Fprintf(w, "Forgot %q. The device still knows this tool's key: revoke it there with `tailpaw agent revoke`.\n", args[0])
			}))
		},
	}
}

func newInfoCmd(st *state) *cobra.Command {
	var flag string
	cmd := &cobra.Command{
		Use:   "info [device]",
		Short: "Describe a device: platform, shells, limits, how it is reached",
		Long: "Describe a device. Call this before running commands on it: the shell differs\n" +
			"between devices (PowerShell or cmd on Windows, sh elsewhere), and this says\n" +
			"which one a command is written for, along with the limits the device enforces.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var info protocol.DeviceInfo
			err := st.withNamedDevice(cmd, args, flag, func(_ *client.Client, s *client.Session) error {
				var err error
				info, err = s.Info(cmd.Context())
				return err
			})
			if err != nil {
				return err
			}
			return failCmd(st, st.emit(client.WithoutSecrets(info), func(w io.Writer) { printDeviceInfo(w, info) }))
		},
	}
	cmd.Flags().StringVarP(&flag, "device", "d", "", "the device, when it is not given as an argument")
	return cmd
}

// pingResult is one device's answer.
type pingResult struct {
	Device string `json:"device"`
	Route  string `json:"route"`
	RTTMS  int64  `json:"rtt_ms"`
}

func newPingCmd(st *state) *cobra.Command {
	var flag string
	cmd := &cobra.Command{
		Use:   "ping [device]",
		Short: "Check that a device is reachable, and say over which route",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var res pingResult
			err := st.withNamedDevice(cmd, args, flag, func(_ *client.Client, s *client.Session) error {
				res = pingResult{Device: s.Device().Name, Route: string(s.Path()), RTTMS: s.RTT().Milliseconds()}
				return nil
			})
			if err != nil {
				return err
			}
			return failCmd(st, st.emit(res, func(w io.Writer) {
				fmt.Fprintf(w, "%s answers over %s in %d ms.\n", res.Device, res.Route, res.RTTMS)
			}))
		},
	}
	cmd.Flags().StringVarP(&flag, "device", "d", "", "the device, when it is not given as an argument")
	return cmd
}

// printDeviceInfo renders a device's description for a person.
func printDeviceInfo(w io.Writer, info protocol.DeviceInfo) {
	fmt.Fprintf(w, "%s: %s/%s, agent %s\n", info.Name, info.OS, info.Arch, info.Version)
	fmt.Fprintf(w, "  host key:    %s\n", info.HostKey)
	fmt.Fprintf(w, "  shells:      %s (also: %s)\n", info.Shells.Default, strings.Join(info.Shells.Available, ", "))
	fmt.Fprintf(w, "  user:        %s at %s\n", info.User, info.Home)
	fmt.Fprintf(w, "  LAN:         %s, ssh port %d\n", describeLANMode(info.LAN.LANMode), info.LAN.SSHPort)
	fmt.Fprintf(w, "  tunnel:      %s\n", describeTunnel(info.Tunnel))
	if info.Forwarding.LoopbackOnly {
		fmt.Fprintf(w, "  forwarding:  this device's own loopback services only\n")
	}
	fmt.Fprintf(w, "  limits:      %d tasks at once, default timeout %s, %d KiB of output per stream inline\n",
		info.Limits.MaxRunning, time.Duration(info.Limits.DefaultTimeoutS*float64(time.Second)).Round(time.Second), info.Limits.MaxInlineBytes>>10)
}

func describeLANMode(mode string) string {
	switch mode {
	case protocol.LANModeBoth:
		return "SSH directly, or through the device's own relay"
	case protocol.LANModeDirect:
		return "SSH directly"
	case protocol.LANModeTunnel:
		return "through the device's own relay"
	}
	return "not on a LAN"
}

func describeTunnel(t protocol.TunnelInfo) string {
	switch {
	case t.WANAddr != "" && t.WANReady:
		return "public relay, ready (reachable from other networks)"
	case t.WANAddr != "":
		return "public relay chosen, not connected yet"
	case t.WANError != "":
		return "none: " + t.WANError
	}
	return "none"
}
