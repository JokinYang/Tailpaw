package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"tailpaw/internal/client"
	"tailpaw/internal/mcp"
)

// newMCPCmd is `tailpaw mcp`: the whole local side as an MCP server over
// stdio, for an AI agent that speaks MCP rather than a shell.
//
// stdout carries the protocol and nothing else, from the first line to the
// last: an error after the server has started goes to stderr alone, since
// a line of prose on stdout would be a malformed message to the client.
func newMCPCmd(st *state) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Serve the paired devices to an MCP client (Claude Code, Cursor, …) over stdio",
		Long: "Serve the paired devices to an MCP client over standard input and output, as the\n" +
			"Model Context Protocol's stdio transport wants. Register it with a client as the\n" +
			"command `tailpaw mcp`; --path and --offline apply as to every other command.\n\n" +
			"The tools are what the other commands do: list_devices and discover_devices,\n" +
			"device_info, exec and the task tools, the file tools, forward and unforward, and\n" +
			"the terminal tools. Pair a device first, with `tailpaw add`.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			srv, err := mcp.New(mcp.Options{
				DataDir: st.opts.clientDir(), Version: st.opts.Version,
				Connect:      client.ConnectOptions{Paths: st.paths, Offline: st.offline, NoDiscover: st.noDiscover},
				DiscoverPort: st.opts.DiscoverPort, DiscoverMulticast: st.multicast,
				// One writer at a time: tools are served from goroutines
				// of their own, and each connection reports as it goes.
				Logf: st.stderrLine,
			})
			if err != nil {
				return failCmd(st, err) // nothing has been served; stdout is still free
			}
			err = mcp.Serve(cmd.Context(), srv, st.opts.stdin(), st.opts.stdout())
			switch {
			case err == nil, errors.Is(err, context.Canceled):
				return nil // the client went away, or Ctrl-C
			}
			fmt.Fprintf(st.opts.stderr(), "tailpaw: %v\n", err)
			return errSilent
		},
	}
	return cmd
}
