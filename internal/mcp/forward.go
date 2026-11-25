package mcp

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"tailpaw/internal/client"
)

// forward is one live forward: a port on this computer that leads to a port
// on a device's loopback.
type forward struct {
	fw      *client.Forward
	session *client.Session
	device  string
	// remote is the port on the device.
	remote int
}

// forwardEntry is a forward as the tools tell of it.
type forwardEntry struct {
	LocalAddr  string `json:"local_addr" jsonschema:"where it listens on this computer, as \"address:port\""`
	LocalPort  int    `json:"local_port"`
	RemotePort int    `json:"remote_port" jsonschema:"the port it leads to, on the device's loopback"`
	Device     string `json:"device"`
}

func (f *forward) entry() forwardEntry {
	_, port, _ := net.SplitHostPort(f.fw.LocalAddr)
	n, _ := strconv.Atoi(port)
	return forwardEntry{LocalAddr: f.fw.LocalAddr, LocalPort: n, RemotePort: f.remote, Device: f.device}
}

// forwardIn is what forward takes.
type forwardIn struct {
	deviceArg
	Forwards []string `json:"forwards" jsonschema:"each \"[local:]remote\": a port on the device's loopback to reach, and the port it is to listen on here, which is a free one when left out. Such as \"8080\", or \"3000:8080\""`
	Bind     string   `json:"bind,omitempty" jsonschema:"the address to listen on here. The default is 127.0.0.1, so that only this computer can connect; another address exposes the device's port to whoever can reach this computer"`
}

// forwardData is what forward returns: one entry per mapping, in order.
type forwardData struct {
	Forwards []forwardEntry `json:"forwards"`
}

// unforwardIn is what unforward takes.
type unforwardIn struct {
	deviceArg
	LocalAddr string `json:"local_addr,omitempty" jsonschema:"the forward to close, by the local_addr that forward returned. Empty closes every forward of the device"`
}

// unforwardData is what unforward returns.
type unforwardData struct {
	Closed []forwardEntry `json:"closed" jsonschema:"the forwards that were closed; empty when there were none"`
}

func addForwardTools(srv *mcp.Server, s *server) {
	add(srv, s, tool{
		name: "forward",
		description: "Make ports on a device's loopback listen on this computer, where this server runs, as `ssh -L` does: a development server on the device that binds to its LAN address is then at http://127.0.0.1:<local_port> here. " +
			"Each mapping is \"remote\" or \"local:remote\". The forwards last until unforward closes them, until the connection to the device ends, or until this server stops.",
	}, func(ctx context.Context, s *server, in forwardIn) (forwardData, error) {
		if len(in.Forwards) == 0 {
			return forwardData{}, invalid("give at least one \"[local:]remote\" mapping")
		}
		mappings := make([]mapping, 0, len(in.Forwards))
		for _, spec := range in.Forwards {
			m, err := parseMapping(spec)
			if err != nil {
				return forwardData{}, err
			}
			mappings = append(mappings, m)
		}
		device, err := s.device(in.Device)
		if err != nil {
			return forwardData{}, err
		}
		var made []*forward
		err = s.pool.Do(ctx, device, func(sess *client.Session) error {
			for _, m := range mappings {
				// A forward has to outlive the call that asks for it, and
				// the call's context ends with the call. The server's life is
				// what it may run as long as.
				fw, err := sess.Forward(s.life, in.Bind, m.local, m.remote)
				if err != nil {
					return err
				}
				made = append(made, s.track(&forward{fw: fw, session: sess, device: device, remote: m.remote}))
			}
			return nil
		})
		if err != nil {
			// The mappings were asked for together, so they stand or fall
			// together: an agent that got an error should not have to wonder
			// which ones are listening. Earlier forwards of the device are
			// not this call's to undo.
			for _, f := range made {
				s.take(func(x *forward) bool { return x == f })
			}
			return forwardData{}, err
		}
		out := forwardData{Forwards: make([]forwardEntry, len(made))}
		for i, f := range made {
			out.Forwards[i] = f.entry()
			s.logf("mcp: forward %s -> %s:%d", f.fw.LocalAddr, f.device, f.remote)
		}
		return out, nil
	})

	add(srv, s, tool{
		name:        "unforward",
		description: "Close forwards made with forward: the one listening at local_addr, or every forward of the device when local_addr is left out.",
		destructive: true,
	}, func(_ context.Context, s *server, in unforwardIn) (unforwardData, error) {
		if in.LocalAddr == "" {
			device, err := s.device(in.Device)
			if err != nil {
				return unforwardData{}, err
			}
			return unforwardData{Closed: entries(s.take(func(f *forward) bool { return f.device == device }))}, nil
		}
		// With an address, the device is a check rather than a requirement:
		// an address names one forward on its own.
		if in.Device != "" {
			if _, err := s.device(in.Device); err != nil {
				return unforwardData{}, err
			}
		}
		closed := s.take(func(f *forward) bool {
			return f.fw.LocalAddr == in.LocalAddr && (in.Device == "" || f.device == in.Device)
		})
		if len(closed) == 0 {
			return unforwardData{}, refused("forward and unforward report the local address of each",
				"no forward listens at %s", in.LocalAddr)
		}
		return unforwardData{Closed: entries(closed)}, nil
	})
}

// mapping is one "[local:]remote": local is the port to listen on here, and
// 0 for whichever is free.
type mapping struct {
	local, remote int
}

func parseMapping(spec string) (mapping, error) {
	localText, remoteText, hasLocal := strings.Cut(spec, ":")
	if !hasLocal {
		// Only the remote port was given, and it is what came before the
		// colon that was not there.
		localText, remoteText = "", localText
	}
	remote, err := parsePort(remoteText)
	if err != nil || remote == 0 {
		return mapping{}, invalid("not a port mapping %q; want \"[local:]remote\", as in \"8080\" or \"3000:8080\"", spec)
	}
	var local int
	if hasLocal {
		if local, err = parsePort(localText); err != nil {
			return mapping{}, invalid("not a local port %q in %q", localText, spec)
		}
	}
	return mapping{local: local, remote: remote}, nil
}

func parsePort(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 65535 {
		return 0, errors.New("not a port")
	}
	return n, nil
}

// track puts f among the live forwards, and has it leave them when the
// connection it belongs to ends: its listener would go on accepting, and
// drop every connection, since there is nothing behind it any more.
func (s *server) track(f *forward) *forward {
	s.mu.Lock()
	s.forwards = append(s.forwards, f)
	s.mu.Unlock()
	go func() {
		<-f.session.Done()
		if len(s.take(func(x *forward) bool { return x == f })) > 0 {
			s.logf("mcp: forward %s -> %s:%d ended with the connection to the device", f.fw.LocalAddr, f.device, f.remote)
		}
	}()
	return f
}

// take removes the forwards that hit picks out, closes their listeners, and
// returns them in the order they were made.
func (s *server) take(hit func(*forward) bool) []*forward {
	s.mu.Lock()
	var taken []*forward
	kept := s.forwards[:0]
	for _, f := range s.forwards {
		if hit(f) {
			taken = append(taken, f)
			continue
		}
		kept = append(kept, f)
	}
	s.forwards = kept
	s.mu.Unlock()
	for _, f := range taken {
		f.fw.Close() //nolint:errcheck // no longer listening is what was asked
	}
	return taken
}

func entries(forwards []*forward) []forwardEntry {
	out := make([]forwardEntry, len(forwards))
	for i, f := range forwards {
		out[i] = f.entry()
	}
	return out
}
