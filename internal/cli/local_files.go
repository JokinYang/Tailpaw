package cli

import (
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"tailpaw/internal/client"
)

func newLsCmd(st *state) *cobra.Command {
	var flag string
	cmd := &cobra.Command{
		Use:   "ls [device] [path]",
		Short: "List a directory on a device",
		Args:  cobra.RangeArgs(0, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			device, dir := deviceAndPath(st, c, args, flag)
			var entries []fs.FileInfo
			err = st.withDevice(cmd, c, device, func(s *client.Session) error {
				var err error
				entries, err = s.ListDir(cmd.Context(), dir)
				return err
			})
			if err != nil {
				return failCmd(st, err)
			}
			return st.emit(entries, func(w io.Writer) {
				for _, e := range entries {
					name := e.Name()
					if e.IsDir() {
						name += "/"
					}
					fmt.Fprintf(w, "%s %12d %s %s\n", e.Mode(), e.Size(), e.ModTime().Format("2006-01-02 15:04"), name)
				}
			})
		},
	}
	cmd.Flags().StringVarP(&flag, "device", "d", "", "the device, when only the path is given as an argument")
	return cmd
}

// deviceAndPath settles which device and which path a file command is about.
// Without a path, it is the device's working directory, which the device
// resolves.
func deviceAndPath(st *state, c *client.Client, args []string, flag string) (device, path string) {
	switch {
	case flag != "" && len(args) >= 1:
		device, path = flag, args[0]
	case flag != "":
		device, path = flag, "."
	case len(args) >= 2:
		device, path = args[0], args[1]
	case len(args) == 1:
		device, path = args[0], "."
	default:
		device, _ = st.deviceName(c, nil, "")
		path = "."
	}
	return device, path
}

// deviceAndFile settles which device and which single path a file command is
// about. With one argument the device is the only paired one.
func deviceAndFile(st *state, c *client.Client, args []string, flag string) (device, path string, err error) {
	switch {
	case flag != "" && len(args) == 1:
		device, path = flag, args[0]
	case len(args) == 2:
		device, path = args[0], args[1]
	case len(args) == 1:
		device, err = st.deviceName(c, nil, "")
		path = args[0]
	}
	if err == nil && (device == "" || path == "") {
		err = usageErr("give a device and a path: `<device> <path>`")
	}
	return device, path, err
}

func newCatCmd(st *state) *cobra.Command {
	var (
		flag    string
		maxSize int64
	)
	cmd := &cobra.Command{
		Use:   "cat [device] <path>",
		Short: "Print a file from a device, as it is",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			device, path, err := deviceAndFile(st, c, args, flag)
			if err != nil {
				return failCmd(st, err)
			}
			var data []byte
			var truncated bool
			err = st.withDevice(cmd, c, device, func(s *client.Session) error {
				var err error
				data, truncated, err = s.ReadFile(cmd.Context(), path, maxSize)
				return err
			})
			if err != nil {
				return failCmd(st, err)
			}
			out := st.opts.stdout()
			out.Write(data) //nolint:errcheck // the file's own bytes, as they are
			if truncated {
				fmt.Fprintf(st.opts.stderr(), "[showing the first %d bytes]\n", len(data))
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&flag, "device", "d", "", "the device, when only the path is given as an argument")
	cmd.Flags().Int64Var(&maxSize, "max-size", 0, "print at most this many bytes")
	return cmd
}

func newPutCmd(st *state) *cobra.Command {
	var (
		flag      string
		overwrite bool
	)
	cmd := &cobra.Command{
		Use:   "put <device> <local file> <remote path>",
		Short: "Upload a file to a device",
		Args:  cobra.RangeArgs(2, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			device, local, remote := transferArgs(args, flag)
			if device == "" || local == "" || remote == "" {
				return failCmd(st, usageErr("give a device, a local file and a remote path"))
			}
			var res client.TransferResult
			err = st.withDevice(cmd, c, device, func(s *client.Session) error {
				var err error
				res, err = s.Upload(cmd.Context(), local, remote, overwrite)
				return err
			})
			if err != nil {
				return failCmd(st, err)
			}
			return st.emit(res, func(w io.Writer) {
				fmt.Fprintf(w, "uploaded %d bytes to %s (sha256 %s)\n", res.Bytes, res.Path, res.SHA256)
			})
		},
	}
	cmd.Flags().StringVarP(&flag, "device", "d", "", "the device, when only the files are given as arguments")
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace a remote file that already exists")
	return cmd
}

func newGetCmd(st *state) *cobra.Command {
	var flag string
	cmd := &cobra.Command{
		Use:   "get <device> <remote path> [local file]",
		Short: "Download a file from a device",
		Args:  cobra.RangeArgs(1, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			device, remote, local := transferArgs(args, flag)
			if device == "" || remote == "" {
				return failCmd(st, usageErr("give a device and a remote path"))
			}
			var res client.TransferResult
			err = st.withDevice(cmd, c, device, func(s *client.Session) error {
				var err error
				res, err = s.Download(cmd.Context(), remote, local)
				return err
			})
			if err != nil {
				return failCmd(st, err)
			}
			return st.emit(res, func(w io.Writer) {
				fmt.Fprintf(w, "downloaded %d bytes to %s (sha256 %s)\n", res.Bytes, res.Path, res.SHA256)
			})
		},
	}
	cmd.Flags().StringVarP(&flag, "device", "d", "", "the device, when only the file is given as the argument")
	return cmd
}

// transferArgs settles which device and which files a transfer is about.
// A download without a local name keeps the remote file's name.
func transferArgs(args []string, flag string) (device, a, b string) {
	switch {
	case flag != "" && len(args) >= 2:
		device, a, b = flag, args[0], args[1]
	case flag != "" && len(args) == 1:
		device, a, b = flag, args[0], baseName(args[0])
	case len(args) >= 3:
		device, a, b = args[0], args[1], args[2]
	case len(args) == 2:
		device, a, b = args[0], args[1], baseName(args[1])
	}
	return device, a, b
}

// baseName is the last element of a remote path, which uses slashes.
func baseName(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

func newForwardCmd(st *state) *cobra.Command {
	var (
		flag string
		bind string
	)
	cmd := &cobra.Command{
		Use:   "forward [device] [local:]remote-port...",
		Short: "Forward local ports to a device's own services",
		Long:  "Listen on this computer and forward each local port to the same or a named port on the device's loopback interface, as `ssh -L` does. Forwards last until Ctrl-C.",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			device, specs := forwardArgs(st, c, args, flag)
			if device == "" || len(specs) == 0 {
				return failCmd(st, usageErr("give a device and at least one `[local:]remote` port"))
			}
			return st.withDevice(cmd, c, device, func(s *client.Session) error {
				var forwards []*client.Forward
				defer func() {
					for _, f := range forwards {
						f.Close() //nolint:errcheck // shutting down
					}
				}()
				for _, spec := range specs {
					local, remote, err := parseForward(spec)
					if err != nil {
						return err
					}
					f, err := s.Forward(cmd.Context(), bind, local, remote)
					if err != nil {
						return err
					}
					forwards = append(forwards, f)
					fmt.Fprintf(st.opts.stdout(), "forwarding %s -> %s:%d\n", f.LocalAddr, device, remote)
				}
				<-cmd.Context().Done()
				return nil
			})
		},
	}
	cmd.Flags().StringVarP(&flag, "device", "d", "", "the device, when only the ports are given as arguments")
	cmd.Flags().StringVar(&bind, "bind", "127.0.0.1", "local address to listen on")
	return cmd
}

// forwardArgs settles which device and which port mappings a forward is about.
func forwardArgs(st *state, c *client.Client, args []string, flag string) (device string, specs []string) {
	if flag != "" {
		return flag, args
	}
	if len(args) >= 1 {
		return args[0], args[1:]
	}
	device, _ = st.deviceName(c, nil, "")
	return device, nil
}

// parseForward reads "[local:]remote".
func parseForward(spec string) (local, remote int, err error) {
	localS, remoteS, hasLocal := strings.Cut(spec, ":")
	remote, err = parsePort(remoteS)
	if err != nil {
		return 0, 0, usageErr(fmt.Sprintf("not a port mapping %q; want `[local:]remote`", spec))
	}
	if hasLocal {
		local, err = parsePort(localS)
		if err != nil {
			return 0, 0, usageErr(fmt.Sprintf("not a local port %q", localS))
		}
	}
	return local, remote, nil
}

func parsePort(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 65535 {
		return 0, fmt.Errorf("not a port: %q", s)
	}
	return n, nil
}
