package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"tailpaw/internal/client"
)

// `tailpaw ssh` is the one command that is for a person rather than a
// program: it puts the local terminal on the device, as `ssh` does. An AI
// agent has no terminal; it has `exec`, `task_start` and the terminal
// tasks, which keep what the program wrote.

func newSSHCmd(st *state) *cobra.Command {
	var flag string
	cmd := &cobra.Command{
		Use:   "ssh <device> [command...]",
		Short: "Open a terminal on a device, or run a command with its streams attached",
		Long: "Open an interactive terminal on a device: the device's shell, reading what you type\n" +
			"as you type it, in the size of your window. With a command, that command runs on the\n" +
			"terminal instead.\n\n" +
			"When this tool's input is not a terminal, as when its output is piped, no terminal is\n" +
			"asked for: the command runs with its streams attached to this tool's, and its exit\n" +
			"status is this tool's.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			device, command := "", ""
			switch {
			case flag != "":
				device, command = flag, strings.TrimSpace(strings.Join(args, " "))
			case len(args) >= 1:
				device, command = args[0], strings.TrimSpace(strings.Join(args[1:], " "))
			}
			command = strings.TrimSpace(strings.TrimPrefix(command, "--"))
			switch {
			case device == "":
				return failCmd(st, usageErr("which device? `tailpaw ssh <device>`"))
			case command == "" && !st.interactive():
				return failCmd(st, errors.New("an interactive shell needs a terminal to run in; give a command, or use `tailpaw exec`"))
			}
			return st.withNamedDevice(cmd, []string{device}, "", func(_ *client.Client, s *client.Session) error {
				if st.interactive() {
					return st.onTerminal(cmd, s, command)
				}
				code, err := s.RunStreamed(cmd.Context(), command, nil, st.opts.stdin(), st.opts.stdout(), st.opts.stderr())
				return exitWith(code, err)
			})
		},
	}
	cmd.Flags().StringVarP(&flag, "device", "d", "", "the device, when the command is the first argument")
	return cmd
}

// exitWith turns a remote exit status into the command's own, and an error
// from the session into one that says what it was.
func exitWith(code int, err error) error {
	if err != nil {
		return fmt.Errorf("the session ended with %w", err)
	}
	if code != 0 {
		return ExitError{Code: max(code, 1)} // -1, a death by signal, is a failure
	}
	return nil
}

// resizePoll is how often a terminal that reports no resize, as Windows's
// does not, is asked for its size.
const resizePoll = 250 * time.Millisecond

// onTerminal runs an interactive session: the local terminal is put in raw
// mode, so that every key reaches the device as it is and everything the
// device draws comes out as it is drawn; the device is told when the
// window changes size; and when the session ends, the terminal is put
// back and the exit status is the program's.
func (st *state) onTerminal(cmd *cobra.Command, s *client.Session, command string) error {
	ctx := cmd.Context()
	in, out := st.opts.stdin(), st.opts.stdout()
	local, err := st.enterLocalTerminal(in, out)
	if err != nil {
		return err
	}
	defer local.close()

	term, err := s.OpenTerminal(ctx, client.TerminalRequest{Command: command, Cols: local.cols, Rows: local.rows})
	if err != nil {
		return err
	}
	defer term.Close() //nolint:errcheck // ended either way

	// This tool going away ends the session, and with it the program.
	stop := context.AfterFunc(ctx, func() { term.Close() }) //nolint:errcheck
	defer stop()

	// The window's size follows the local one's.
	go func() {
		for size := range local.resizes {
			term.Resize(size[0], size[1]) //nolint:errcheck // a terminal that is gone has no size to change
		}
	}()

	// What the person types, until the terminal's input ends.
	go func() {
		buf := make([]byte, 8<<10)
		for {
			n, err := in.Read(buf)
			if n > 0 {
				term.Write(buf[:n]) //nolint:errcheck // a closed session ends this below
			}
			if err != nil {
				term.Close() //nolint:errcheck // there is nobody left to type
				return
			}
		}
	}()

	// What the device draws, until the session ends.
	io.Copy(out, term) //nolint:errcheck // the session's end is what ends it
	code, err := term.Wait()
	local.close() // put the terminal back before anything else is written
	return exitWith(code, err)
}
