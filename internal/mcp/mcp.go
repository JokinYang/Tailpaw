// Package mcp exposes the local side of Tailpaw as an MCP server: what
// package client reaches on paired devices, as tools for an AI agent.
// `tailpaw mcp` runs it over stdio.
//
// Every tool answers in one shape, the one the CLI's --json prints:
// {"ok":true,"data":…} when it worked, and {"ok":false,"error":{…}} when it
// did not, with a stable code in the error. A failure is a tool error in
// MCP's terms as well, carrying that JSON as its content, so that an agent
// can act on the code rather than on prose.
//
// Two rules hold for everything a tool returns, because all of it ends up in
// a model's transcript. Nothing reaches stdout but protocol frames:
// diagnostics go to Options.Logf. And the tailcat addresses that the
// registry and a device's own description hold are left out, since they
// carry the device's pre-shared key: whoever reads one can reach the device.
package mcp

import (
	"context"
	"io"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"tailpaw/internal/client"
)

// Options configure the server.
type Options struct {
	// DataDir is where the local tool keeps devices.json and its key. Empty
	// means client.DefaultDir.
	DataDir string
	// Version is this build's version, which the server reports in its
	// instructions and its implementation info.
	Version string
	// Connect restricts how devices are reached; see client.ConnectOptions.
	Connect client.ConnectOptions
	// DiscoverPort is the UDP port devices answer discovery probes on, for
	// the discover_devices tool. Zero means the usual one.
	DiscoverPort int
	// DiscoverMulticast also sends probes to the multicast group; see
	// client.Config.DiscoverMulticast.
	DiscoverMulticast bool
	// Logf receives diagnostics: what the client and the tunnel layer say,
	// and what the server does with forwards. Nil discards them. It must
	// never write to stdout, which carries the protocol.
	Logf func(format string, args ...any)
}

// New builds the MCP server with every tool, over the local tool's data in
// opts.DataDir.
//
// The paired devices are read here, and only here: pair a device before
// calling New, not while the server runs. The server keeps one connection
// open to each device it is used with, and Serve closes them when it
// returns. A server serves once.
func New(opts Options) (*mcp.Server, error) {
	return start(opts, nil)
}

// start is New with tune applied to the local tool's configuration first.
// Tests use it to look for devices on other ports than the usual ones.
func start(opts Options, tune func(*client.Config)) (*mcp.Server, error) {
	cfg := client.Config{DataDir: opts.DataDir, DiscoverPort: opts.DiscoverPort, DiscoverMulticast: opts.DiscoverMulticast, Logf: opts.Logf}
	if tune != nil {
		tune(&cfg)
	}
	c, err := client.Open(cfg)
	if err != nil {
		return nil, err
	}
	s := newServer(c, opts)
	version := opts.Version
	if version == "" {
		version = "dev"
	}
	srv := mcp.NewServer(
		&mcp.Implementation{
			Name:        "tailpaw",
			Title:       "Tailpaw",
			Description: "Remote devices for an AI agent: commands, files, ports and terminals over SSH.",
			Version:     version,
		},
		&mcp.ServerOptions{Instructions: instructions(version)},
	)
	// Added first, so that it is the outermost: it has to see what the
	// tools answer, and what the SDK answers in their place.
	srv.AddReceivingMiddleware(contractErrors)
	s.addTools(srv)
	servers.Store(srv, s)
	return srv, nil
}

// servers holds what each server built here works with. New hands out the
// SDK's *mcp.Server, which has nowhere to keep a connection pool, and Serve
// has nothing else to go by.
var servers sync.Map // *mcp.Server → *server

// Serve runs the server over stdio until ctx ends or the client closes its
// side. in and out are the transport's streams: os.Stdin and os.Stdout in
// production, pipes in tests. Nothing is written to out but protocol
// frames.
//
// Serve returns ctx.Err() when ctx ended first, and nil when the client went
// away. Either way the server's connections to its devices are closed by
// then, and its forwards with them. Last, out is closed if it can be: a
// client learns that the server is gone by its output ending, and should
// not have to wait for the process to exit.
func Serve(ctx context.Context, srv *mcp.Server, in io.Reader, out io.Writer) error {
	defer closeOutput(out)
	if v, ok := servers.Load(srv); ok {
		s := v.(*server)
		defer s.close()
		// Calls in flight end with the server, not only with their own
		// request: the SDK lets them finish before it closes the
		// connection, so a long poll that watched nothing but its request
		// would hold the shutdown up until the device answered.
		stop := context.AfterFunc(ctx, s.stop)
		defer stop()
	}
	return srv.Run(ctx, &mcp.IOTransport{Reader: io.NopCloser(in), Writer: nopWriter{out}})
}

// closeOutput ends out, when ending it is something it can do.
func closeOutput(out io.Writer) {
	if c, ok := out.(io.Closer); ok {
		c.Close() //nolint:errcheck // there is nobody left to tell
	}
}

// nopWriter is out as the transport wants it. The transport closes its
// streams when its connection ends, which is too early to end the server's
// output: Serve does that once everything else is released.
type nopWriter struct{ io.Writer }

func (nopWriter) Close() error { return nil }
