package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"tailpaw/internal/client"
	"tailpaw/internal/protocol"
)

// commandOf settles which device a command is for and what the command
// is. The device is the first argument, or --device when the command is
// the first argument. A "--" between the two is conventional, and cobra
// has usually taken it already.
func (st *state) commandOf(args []string, flag string) (device, command string, err error) {
	if flag != "" {
		device, command = flag, strings.TrimSpace(strings.Join(args, " "))
	} else if len(args) >= 1 {
		device, command = args[0], strings.TrimSpace(strings.Join(args[1:], " "))
	}
	command = strings.TrimSpace(strings.TrimPrefix(command, "--"))
	switch {
	case device == "":
		err = usageErr("which device? `tailpaw exec <device> -- <command>`")
	case command == "":
		err = usageErr("what command? `tailpaw exec %s -- <command>`", device)
	}
	return device, command, err
}

// commandFlags are the options of the commands that run a command line
// on a device.
type commandFlags struct {
	device, shell, cwd, encoding string
	env                          []string
	timeout, wait                time.Duration
	// stdin asks for a stdin the task reads, for `tailpaw start`.
	stdin bool
}

// withWait says whether --wait applies: exec waits, start does not.
func (cf *commandFlags) register(f *pflag.FlagSet, withWait bool) {
	// Flags come before the device and the command: everything after the
	// device belongs to the command, dashes included.
	f.SetInterspersed(false)
	f.StringVarP(&cf.device, "device", "d", "", "the device, when the command is the first argument")
	f.StringVar(&cf.shell, "shell", "", "run the command with this shell (see `tailpaw info`)")
	f.StringVar(&cf.cwd, "cwd", "", "working directory on the device")
	f.StringArrayVar(&cf.env, "env", nil, "KEY=VALUE to set on the device (repeatable)")
	f.StringVar(&cf.encoding, "encoding", protocol.EncodingSystem,
		"encoding on Windows: system (the device's own code page, for what the command writes and reads) or utf8 (UTF-8 for both; system tools then say things in English)")
	durationFlag(f, &cf.timeout, "timeout", 0, "end the command after this long (a number is seconds; default: the device's)")
	f.BoolVar(&cf.stdin, "stdin", false, "keep the command's standard input open for `tailpaw write`")
	if withWait {
		durationFlag(f, &cf.wait, "wait", 10*time.Second, "how long to wait for the command before handing it off (a number is seconds; 0 hands it off at once)")
	}
}

// env turns --env flags into the request's map.
func (cf *commandFlags) envMap() (map[string]string, error) {
	m := map[string]string{}
	for _, kv := range cf.env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, usageErr("--env wants KEY=VALUE, got %q", kv)
		}
		m[k] = v
	}
	return m, nil
}

// request is the task a command line starts.
func (cf *commandFlags) request(command string) (protocol.TaskStartRequest, error) {
	env, err := cf.envMap()
	if err != nil {
		return protocol.TaskStartRequest{}, err
	}
	switch cf.encoding {
	case protocol.EncodingSystem, protocol.EncodingUTF8:
	default:
		return protocol.TaskStartRequest{}, usageErr("--encoding wants %q or %q, got %q", protocol.EncodingSystem, protocol.EncodingUTF8, cf.encoding)
	}
	return protocol.TaskStartRequest{
		Command: command, Shell: cf.shell, Dir: cf.cwd, Env: env, Encoding: cf.encoding, Stdin: cf.stdin,
		TimeoutS: cf.timeout.Seconds(),
	}, nil
}

func newExecCmd(st *state) *cobra.Command {
	var cf commandFlags
	cmd := &cobra.Command{
		Use:   "exec [device] -- <command>",
		Short: "Run a command on a device and wait for it",
		Long: "Run a command on a device and wait up to --wait for it to finish. The exit status\n" +
			"is the command's own, and its output arrives as the device produced it, decoded\n" +
			"(with --json, the encoding it took is named).\n\n" +
			"A command still running when the wait is over is handed off: it keeps running on\n" +
			"the device, unattended, and is not started again. What it wrote so far comes back\n" +
			"now; follow it with `tailpaw output <device> <task> --follow`, and stop it with\n" +
			"`tailpaw kill`. With --wait 0 it is handed off at once, with what it wrote by\n" +
			"then. Call `tailpaw info` first to learn which shell the device runs\n" +
			"commands with.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			device, command, err := st.commandOf(args, cf.device)
			if err != nil {
				return failCmd(st, err)
			}
			req, err := cf.request(command)
			if err != nil {
				return failCmd(st, err)
			}
			// `--wait 0` is no waiting at all: the command comes back at
			// once, handed off, as wait_s: 0 does for the MCP tools. Only
			// the flag left out means the default.
			wait := cf.wait
			if cmd.Flags().Changed("wait") && wait == 0 {
				wait = -1
			}
			var res client.ExecResult
			err = st.withNamedDevice(cmd, []string{device}, "", func(_ *client.Client, s *client.Session) error {
				var err error
				res, err = s.Exec(cmd.Context(), command, client.ExecOptions{
					Shell: req.Shell, Dir: req.Dir, Env: req.Env, Encoding: req.Encoding,
					Timeout: cf.timeout, Wait: wait,
				})
				return err
			})
			if err != nil {
				return err
			}
			if st.json {
				return failCmd(st, st.emit(res, nil))
			}
			out, errOut := st.opts.stdout(), st.opts.stderr()
			io.WriteString(out, res.Stdout.Text)    //nolint:errcheck // the command's own output
			io.WriteString(errOut, res.Stderr.Text) //nolint:errcheck
			if res.Handoff {
				fmt.Fprintf(errOut, "[still running as task %s: follow it with `tailpaw output %s %s --follow`, stop it with `tailpaw kill %s %s`]\n",
					res.TaskID, device, res.TaskID, device, res.TaskID)
				return nil
			}
			if res.TimedOut {
				fmt.Fprintf(errOut, "[ended by its timeout after %s]\n", cf.timeout)
			}
			if res.Truncated {
				fmt.Fprintf(errOut, "[output truncated: read the rest with `tailpaw output %s %s`]\n", device, res.TaskID)
			}
			if res.ExitCode != nil && *res.ExitCode != 0 {
				return ExitError{Code: *res.ExitCode}
			}
			return nil
		},
	}
	cf.register(cmd.Flags(), true)
	return cmd
}

func newStartCmd(st *state) *cobra.Command {
	var cf commandFlags
	cmd := &cobra.Command{
		Use:   "start [device] -- <command>",
		Short: "Start a command on a device and return its task id at once",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			device, command, err := st.commandOf(args, cf.device)
			if err != nil {
				return failCmd(st, err)
			}
			req, err := cf.request(command)
			if err != nil {
				return failCmd(st, err)
			}
			var res protocol.TaskStartResult
			err = st.withNamedDevice(cmd, []string{device}, "", func(_ *client.Client, s *client.Session) error {
				var err error
				res, err = s.TaskStart(cmd.Context(), req)
				return err
			})
			if err != nil {
				return err
			}
			return failCmd(st, st.emit(res, func(w io.Writer) {
				fmt.Fprintf(w, "task %s: %s\n", res.Task.ID, res.Task.Status)
			}))
		},
	}
	cf.register(cmd.Flags(), false)
	return cmd
}

// taskLine is one task in a listing.
func taskLine(w io.Writer, t protocol.TaskInfo) {
	exit := "-"
	if t.ExitCode != nil {
		exit = fmt.Sprint(*t.ExitCode)
	}
	outcome := t.Outcome
	if outcome == "" {
		outcome = "-"
	}
	command := t.Command
	if r := []rune(command); len(r) > 60 {
		command = string(r[:57]) + "…"
	}
	fmt.Fprintf(w, "%-14s %-9s %-8s %-4s %-7s %s\n", t.ID, t.Status, outcome, exit, since(t.StartedAt), command)
}

func newTasksCmd(st *state) *cobra.Command {
	var flag string
	cmd := &cobra.Command{
		Use:     "tasks [device]",
		Aliases: []string{"ps"},
		Short:   "List a device's tasks, newest first",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var tasks []protocol.TaskInfo
			err := st.withNamedDevice(cmd, args, flag, func(_ *client.Client, s *client.Session) error {
				var err error
				tasks, err = s.TaskList(cmd.Context())
				return err
			})
			if err != nil {
				return err
			}
			if tasks == nil {
				tasks = []protocol.TaskInfo{}
			}
			return failCmd(st, st.emit(tasks, func(w io.Writer) {
				if len(tasks) == 0 {
					fmt.Fprintln(w, "No task on the device.")
					return
				}
				fmt.Fprintf(w, "%-14s %-9s %-8s %-4s %-7s %s\n", "TASK", "STATUS", "OUTCOME", "EXIT", "AGO", "COMMAND")
				for _, t := range tasks {
					taskLine(w, t)
				}
			}))
		},
	}
	cmd.Flags().StringVarP(&flag, "device", "d", "", "the device, when it is not given as an argument")
	return cmd
}

func newOutputCmd(st *state) *cobra.Command {
	var (
		flag, stream string
		offset       int64
		maxBytes     int
		follow       bool
		wait         time.Duration
	)
	cmd := &cobra.Command{
		Use:   "output <device> <task>",
		Short: "Read a task's output, from an offset, optionally until it ends",
		Long: "Read a task's output from --offset (a byte offset; 0 is the start) and print it.\n" +
			"--follow keeps reading until the task ends, so a command handed off by `exec` can be\n" +
			"watched to the end. --stream picks stdout (the default), stderr or tty.",
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			device, id, err := deviceAndTask(args, flag)
			if err != nil {
				return failCmd(st, err)
			}
			enc := json.NewEncoder(st.opts.stdout()) // compact: one object a line, for a stream
			err = st.withNamedDevice(cmd, []string{device}, "", func(_ *client.Client, s *client.Session) error {
				return s.FollowOutput(cmd.Context(), protocol.TaskOutputRequest{
					ID: id, Stream: stream, Offset: offset, MaxBytes: maxBytes, WaitS: wait.Seconds(),
				}, follow, func(res protocol.TaskOutputResult, text client.Decoded) error {
					if !st.json {
						_, err := io.WriteString(st.opts.stdout(), text.Text)
						return err
					}
					return enc.Encode(map[string]any{
						"ok": true,
						"data": map[string]any{
							"device": device, "task_id": id, "stream": stream, "start": res.Start, "next": res.Next,
							"reset": res.Reset, "eof": res.EOF, "encoding": text.Encoding, "data": text.Text,
							"data_base64": res.Data,
						},
					})
				})
			})
			return failCmd(st, err)
		},
	}
	f := cmd.Flags()
	f.StringVarP(&flag, "device", "d", "", "the device, when only the task is given as an argument")
	f.StringVar(&stream, "stream", protocol.StreamStdout, "stdout, stderr or tty")
	f.Int64Var(&offset, "offset", 0, "byte offset to read from")
	f.IntVar(&maxBytes, "max-bytes", 0, "read at most this many bytes, then stop (default: all there is)")
	f.BoolVar(&follow, "follow", false, "keep reading until the task ends")
	durationFlag(cmd.Flags(), &wait, "wait", 5*time.Second, "with --follow: how long to wait for new output before asking again (a number is seconds)")
	return cmd
}

// deviceAndTask settles which device and task an output command is about.
func deviceAndTask(args []string, flag string) (device, id string, err error) {
	switch {
	case len(args) == 2:
		device, id = args[0], args[1]
	case len(args) == 1 && flag != "":
		device, id = flag, args[0]
	default:
		err = usageErr("give a device and a task: `tailpaw output <device> <task>`")
	}
	return device, id, err
}

func newKillCmd(st *state) *cobra.Command {
	var flag string
	cmd := &cobra.Command{
		Use:   "kill <device> <task>",
		Short: "End a task on a device, with everything it started",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			device, id, err := deviceAndTask(args, flag)
			if err != nil {
				return failCmd(st, err)
			}
			var info protocol.TaskInfo
			err = st.withNamedDevice(cmd, []string{device}, "", func(_ *client.Client, s *client.Session) error {
				var err error
				info, err = s.TaskKill(cmd.Context(), id)
				return err
			})
			if err != nil {
				return err
			}
			return failCmd(st, st.emit(info, func(w io.Writer) {
				fmt.Fprintf(w, "task %s: %s (%s)\n", info.ID, info.Status, info.Outcome)
			}))
		},
	}
	cmd.Flags().StringVarP(&flag, "device", "d", "", "the device, when only the task is given as an argument")
	return cmd
}

func newWriteCmd(st *state) *cobra.Command {
	var (
		flag       string
		closeInput bool
	)
	cmd := &cobra.Command{
		Use:   "write <device> <task>",
		Short: "Send input to a task's stdin, or close the stdin",
		Long: "Send what this tool reads on its standard input to the task's stdin: the task has to\n" +
			"have been started with --stdin. `echo hi | tailpaw write dev <task>` feeds it a line.\n" +
			"With --close nothing is sent and the stdin is closed instead, which releases a\n" +
			"program that reads its input to the end.",
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			device, id, err := deviceAndTask(args, flag)
			if err != nil {
				return failCmd(st, err)
			}
			// Only a write reads this tool's input. With --close there is
			// nothing to send, and an input that never ends, as one handed
			// down by a shell tool may not, must not hold the close up.
			var data []byte
			if !closeInput {
				if data, err = io.ReadAll(st.opts.stdin()); err != nil {
					return failCmd(st, err)
				}
			}
			written := 0
			err = st.withNamedDevice(cmd, []string{device}, "", func(_ *client.Client, s *client.Session) error {
				if closeInput {
					return s.TaskCloseInput(cmd.Context(), id)
				}
				var err error
				written, err = s.TaskWrite(cmd.Context(), id, data)
				return err
			})
			if err != nil {
				return err
			}
			data = nil // no need to keep the input around
			return failCmd(st, st.emit(map[string]any{"task_id": id, "written": written, "closed": closeInput}, func(w io.Writer) {
				if closeInput {
					fmt.Fprintf(w, "task %s: stdin closed\n", id)
				} else {
					fmt.Fprintf(w, "task %s: %d bytes written\n", id, written)
				}
			}))
		},
	}
	cmd.Flags().StringVarP(&flag, "device", "d", "", "the device, when only the task is given as an argument")
	cmd.Flags().BoolVar(&closeInput, "close", false, "close the task's stdin instead of writing to it")
	return cmd
}
