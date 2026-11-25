package cli

import (
	"encoding/base64"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"tailpaw/internal/client"
)

// The file commands take the device either as their first argument or as
// --device, so that a path that is the only argument works both ways:
// `tailpaw cat pc C:\log.txt` and `tailpaw cat --device pc C:\log.txt`.

// fileEntry is a directory listing's entry as it is printed and encoded.
type fileEntry struct {
	Name    string    `json:"name"`
	IsDir   bool      `json:"is_dir"`
	Size    int64     `json:"size"`
	Mode    string    `json:"mode"`
	ModTime time.Time `json:"mod_time"`
}

// fileEntries turns a directory listing into what is printed and encoded.
func fileEntries(infos []fs.FileInfo) []fileEntry {
	out := make([]fileEntry, 0, len(infos))
	for _, i := range infos {
		out = append(out, fileEntry{Name: i.Name(), IsDir: i.IsDir(), Size: i.Size(), Mode: i.Mode().String(), ModTime: i.ModTime()})
	}
	return out
}

// deviceAndPath settles which device and which path a file command is
// about. Without a path, it is the device's working directory.
func (st *state) deviceAndPath(c *client.Client, args []string, flag string) (device, path string) {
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

// deviceAndFile settles which device and which single path a file command
// is about. With one argument the device is the only paired one.
func (st *state) deviceAndFile(c *client.Client, args []string, flag string) (device, path string, err error) {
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
			device, dir := st.deviceAndPath(c, args, flag)
			var list []fileEntry
			err = st.withNamedDevice(cmd, []string{device}, "", func(_ *client.Client, s *client.Session) error {
				infos, err := s.ListDir(cmd.Context(), dir)
				list = fileEntries(infos)
				return err
			})
			if err != nil {
				return err
			}
			return failCmd(st, st.emit(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintf(w, "(%s is empty)\n", dir)
				}
				for _, e := range list {
					name := e.Name
					if e.IsDir {
						name += "/"
					}
					fmt.Fprintf(w, "%-11s %12d %s %s\n", e.Mode, e.Size, e.ModTime.Format("2006-01-02 15:04"), name)
				}
			}))
		},
	}
	cmd.Flags().StringVarP(&flag, "device", "d", "", "the device, when only the path is given as an argument")
	return cmd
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
			device, path, err := st.deviceAndFile(c, args, flag)
			if err != nil {
				return failCmd(st, err)
			}
			var data []byte
			var truncated bool
			err = st.withNamedDevice(cmd, []string{device}, "", func(_ *client.Client, s *client.Session) error {
				var err error
				data, truncated, err = s.ReadFile(cmd.Context(), path, maxSize)
				return err
			})
			if err != nil {
				return err
			}
			if st.json {
				text := client.Decode(data)
				return failCmd(st, st.emit(map[string]any{
					"device": device, "path": path, "bytes": len(data), "truncated": truncated,
					"encoding": text.Encoding, "text": text.Text, "data_base64": base64.StdEncoding.EncodeToString(data),
				}, nil))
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
			device, local, remote := transferArgs(args, flag)
			if device == "" || local == "" || remote == "" {
				return failCmd(st, usageErr("give a device, a local file and a remote path"))
			}
			var res client.TransferResult
			err := st.withNamedDevice(cmd, []string{device}, "", func(_ *client.Client, s *client.Session) error {
				var err error
				res, err = s.Upload(cmd.Context(), local, remote, overwrite)
				return err
			})
			if err != nil {
				return err
			}
			return failCmd(st, st.emit(res, func(w io.Writer) {
				fmt.Fprintf(w, "uploaded %d bytes to %s (sha256 %s)\n", res.Bytes, res.Path, res.SHA256)
			}))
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
			device, remote, local := transferArgs(args, flag)
			if device == "" || remote == "" {
				return failCmd(st, usageErr("give a device and a remote path"))
			}
			var res client.TransferResult
			err := st.withNamedDevice(cmd, []string{device}, "", func(_ *client.Client, s *client.Session) error {
				var err error
				res, err = s.Download(cmd.Context(), remote, local)
				return err
			})
			if err != nil {
				return err
			}
			return failCmd(st, st.emit(res, func(w io.Writer) {
				fmt.Fprintf(w, "downloaded %d bytes to %s (sha256 %s)\n", res.Bytes, res.Path, res.SHA256)
			}))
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
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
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
		Long: "Listen on this computer and forward each local port to the same or a named port on\n" +
			"the device's loopback interface, as `ssh -L` does. Only services on the device\n" +
			"itself are reachable this way. Forwards last until Ctrl-C.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			device, specs := forwardArgs(st, c, args, flag)
			if device == "" || len(specs) == 0 {
				return failCmd(st, usageErr("give a device and at least one `[local:]remote` port"))
			}
			return st.withNamedDevice(cmd, []string{device}, "", func(_ *client.Client, s *client.Session) error {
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
					fmt.Fprintf(st.opts.stdout(), "forwarding %s -> %s:%d\n", f.LocalAddr, s.Device().Name, remote)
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

// forwardArgs settles which device and which port mappings a forward is
// about.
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
// parseForward reads "[local:]remote": "8080" is the device's port 8080 on
// the local port 8080, "3000:8080" is the device's 8080 on the local
// 3000, and "0:8080" picks a free local port for it.
func parseForward(spec string) (local, remote int, err error) {
	localS, remoteS, hasLocal := strings.Cut(spec, ":")
	if !hasLocal {
		localS, remoteS = "", spec
	}
	remote, err = parsePort(remoteS)
	if err != nil {
		return 0, 0, usageErr("not a port mapping %q; want `[local:]remote`", spec)
	}
	if hasLocal {
		local, err = parsePort(localS)
	} else {
		local = remote
	}
	if err != nil {
		return 0, 0, usageErr("not a port mapping %q; want `[local:]remote`", spec)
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
