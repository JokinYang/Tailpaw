package cli

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"tailpaw/internal/client"
	"tailpaw/internal/protocol"
)

// commandOf settles which device a command is for and what the command is.
// The device is the first argument, or --device when the command is the
// first argument.
func (st *state) commandOf(args []string, flag string) (device, command string, err error) {
	if flag != "" {
		device, command = flag, strings.TrimSpace(strings.Join(args, " "))
	} else if len(args) >= 1 {
		device, command = args[0], strings.TrimSpace(strings.Join(args[1:], " "))
	}
	// A "--" separating the device from the command is conventional.
	command = strings.TrimSpace(strings.TrimPrefix(command, "--"))
	if device == "" {
		err = usageErr("which device? `tailpaw exec <device> -- <command>`")
	}
	if command == "" {
		err = usageErr("what command? `tailpaw exec <device> -- <command>`")
	}
	return device, command, err
}

// usageError says how a command should have been called.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usageErr(msg string) error { return usageError{msg: msg} }

func newExecCmd(st *state) *cobra.Command {
	var (
		flag, shell, cwd string
		env              []string
		wait, timeout    time.Duration
	)
	cmd := &cobra.Command{
		Use:   "exec [device] -- <command>",
		Short: "Run a command on a device and wait for it",
		Long: "Run a command on a device and wait up to --wait for it to finish. A command\n" +
			"still running then is handed off: it keeps running on the device and comes back\n" +
			"with its task id, to follow with `tailpaw output --follow` and to stop with\n" +
			"`tailpaw kill`. The exit status is the command's own; output arrives as the device produced it, with the encoding named in --json.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			device, command, err := st.commandOf(args, flag)
			if err != nil {
				return failCmd(st, err)
			}
			envMap, err := parseEnv(env)
			if err != nil {
				return failCmd(st, err)
			}
			var res client.ExecResult
			err = st.withDevice(cmd, c, device, func(s *client.Session) error {
				var err error
				res, err = s.Exec(cmd.Context(), command, client.ExecOptions{
					Shell: shell, Dir: cwd, Env: envMap, Timeout: timeout, Wait: wait,
				})
				return err
			})
			if err != nil {
				return failCmd(st, err)
			}
			if st.json {
				return st.emit(res, nil)
			}
			st.opts.stdout().Write([]byte(res.Stdout.Text)) //nolint:errcheck // the command's own output
			st.opts.stderr().Write([]byte(res.Stderr.Text)) //nolint:errcheck
			if res.Task.Status == protocol.StatusRunning {
				fmt.Fprintf(st.opts.stderr(), "[still running as task %s: follow it with `tailpaw output %s %s --follow`, stop it with `tailpaw kill %s %s`]\n",
					res.Task.ID, device, res.Task.ID, device, res.Task.ID)
				return nil
			}
			if res.Task.ExitCode != nil && *res.Task.ExitCode != 0 {
				return ExitError{*res.Task.ExitCode}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.SetInterspersed(false) // flags come before the device and the command
	f.StringVarP(&flag, "device", "d", "", "the device, when the command is the first argument")
	f.StringVar(&shell, "shell", "", "run the command with this shell (see `tailpaw info`)")
	f.StringVar(&cwd, "cwd", "", "working directory on the device")
	f.StringSliceVar(&env, "env", nil, "KEY=VALUE to set on the device (repeatable)")
	f.DurationVar(&wait, "wait", 10*time.Second, "how long to wait for the command before handing it off")
	f.DurationVar(&timeout, "timeout", 0, "end the command after this long (default: the device's)")
	return cmd
}

// parseEnv turns KEY=VALUE lines into a map.
func parseEnv(lines []string) (map[string]string, error) {
	m := map[string]string{}
	for _, kv := range lines {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, usageError{fmt.Sprintf("--env wants KEY=VALUE, got %q", kv)}
		}
		m[k] = v
	}
	return m, nil
}

// taskRequest is what the command commands share.
func taskRequest(command, shell, cwd string, env []string, timeout time.Duration) (protocol.TaskStartRequest, error) {
	envMap, err := parseEnv(env)
	if err != nil {
		return protocol.TaskStartRequest{}, err
	}
	return protocol.TaskStartRequest{Command: command, Shell: shell, Dir: cwd, Env: envMap, TimeoutS: timeout.Seconds()}, nil
}

func newStartCmd(st *state) *cobra.Command {
	var (
		flag, shell, cwd string
		env              []string
		timeout          time.Duration
	)
	cmd := &cobra.Command{
		Use:   "start [device] -- <command>",
		Short: "Start a command on a device and return its task id at once",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			device, command, err := st.commandOf(args, flag)
			if err != nil {
				return failCmd(st, err)
			}
			req, err := taskRequest(command, shell, cwd, env, timeout)
			if err != nil {
				return failCmd(st, err)
			}
			var res protocol.TaskStartResult
			err = st.withDevice(cmd, c, device, func(s *client.Session) error {
				var err error
				res, err = s.TaskStart(cmd.Context(), req)
				return err
			})
			if err != nil {
				return failCmd(st, err)
			}
			return st.emit(res, func(w io.Writer) {
				fmt.Fprintf(w, "task %s: %s\n", res.Task.ID, res.Task.Status)
			})
		},
	}
	f := cmd.Flags()
	f.SetInterspersed(false)
	f.StringVarP(&flag, "device", "d", "", "the device, when the command is the first argument")
	f.StringVar(&shell, "shell", "", "run the command with this shell")
	f.StringVar(&cwd, "cwd", "", "working directory on the device")
	f.StringSliceVar(&env, "env", nil, "KEY=VALUE to set on the device (repeatable)")
	f.DurationVar(&timeout, "timeout", 0, "end the task after this long (default: the device's)")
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
	cmd := t.Command
	if runes := []rune(cmd); len(runes) > 60 {
		cmd = string(runes[:57]) + "…"
	}
	fmt.Fprintf(w, "%-14s %-8s %-7s %-4s %-9s %s\n", t.ID, t.Status, outcome, exit, since(t.StartedAt), cmd)
}

// since is a short reading of how long ago t was; "soon" for a zero time.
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

func newTasksCmd(st *state) *cobra.Command {
	var flag string
	cmd := &cobra.Command{
		Use:     "tasks [device]",
		Aliases: []string{"ps"},
		Short:   "List a device's tasks, newest first",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			name, err := st.deviceName(c, args, flag)
			if err != nil {
				return failCmd(st, err)
			}
			var tasks []protocol.TaskInfo
			err = st.withDevice(cmd, c, name, func(s *client.Session) error {
				var err error
				tasks, err = s.TaskList(cmd.Context())
				return err
			})
			if err != nil {
				return failCmd(st, err)
			}
			return st.emit(tasks, func(w io.Writer) {
				if len(tasks) == 0 {
					fmt.Fprintln(w, "No task on the device.")
					return
				}
				fmt.Fprintf(w, "%-14s %-8s %-7s %-4s %-9s %s\n", "TASK", "STATUS", "OUTCOME", "EXIT", "AGO", "COMMAND")
				for _, t := range tasks {
					taskLine(w, t)
				}
			})
		},
	}
	cmd.Flags().StringVarP(&flag, "device", "d", "", "the device, when not given as an argument")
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
		Short: "Read a task's output, from where it was last read",
		Long:  "Read a task's output. --follow keeps reading until the task ends, so a command handed off by `exec` can be watched to the end.",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			device, id, err := deviceAndTask(args, flag)
			if err != nil {
				return failCmd(st, err)
			}
			out := st.opts.stdout()
			err = st.withDevice(cmd, c, device, func(s *client.Session) error {
				return s.FollowOutput(cmd.Context(), protocol.TaskOutputRequest{
					ID: id, Stream: stream, Offset: offset, MaxBytes: maxBytes, WaitS: wait.Seconds(),
				}, follow, func(res protocol.TaskOutputResult, text client.Decoded) error {
					if st.json {
						return st.emit(map[string]any{
							"device": device, "task_id": id, "stream": stream, "start": res.Start, "next": res.Next,
							"reset": res.Reset, "eof": res.EOF, "encoding": text.Encoding, "data": text.Text,
							"raw": res.Data,
						}, nil)
					}
					_, err := io.WriteString(out, text.Text)
					return err
				})
			})
			return failCmd(st, err)
		},
	}
	f := cmd.Flags()
	f.StringVarP(&flag, "device", "d", "", "the device, when only the task is given as an argument")
	f.StringVar(&stream, "stream", protocol.StreamStdout, "stdout, stderr or tty")
	f.Int64Var(&offset, "offset", 0, "byte offset to read from")
	f.IntVar(&maxBytes, "max-bytes", 0, "read at most this many bytes (default 64 KiB)")
	f.BoolVar(&follow, "follow", false, "keep reading until the task ends")
	f.DurationVar(&wait, "wait", 5*time.Second, "with --follow: how long to wait for new output before asking again")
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
		err = usageError{"give a device and a task: `tailpaw output <device> <task>`"}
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
			c, err := st.openClient(0)
			if err != nil {
				return failCmd(st, err)
			}
			device, id, err := deviceAndTask(args, flag)
			if err != nil {
				return failCmd(st, err)
			}
			var info protocol.TaskInfo
			err = st.withDevice(cmd, c, device, func(s *client.Session) error {
				var err error
				info, err = s.TaskKill(cmd.Context(), id)
				return err
			})
			if err != nil {
				return failCmd(st, err)
			}
			return st.emit(info, func(w io.Writer) {
				fmt.Fprintf(w, "task %s: %s (%s)\n", info.ID, info.Status, info.Outcome)
			})
		},
	}
	cmd.Flags().StringVarP(&flag, "device", "d", "", "the device, when only the task is given as an argument")
	return cmd
}
