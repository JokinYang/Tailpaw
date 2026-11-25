package mcp

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"tailpaw/internal/client"
)

// tool is what MCP is told about a tool beyond its schema.
type tool struct {
	name        string
	description string
	// readOnly says the tool changes nothing on the device. destructive,
	// that it may destroy or replace what is there. idempotent, that calling
	// it again with the same arguments has no further effect, which is only
	// meaningful for a tool that is not read-only.
	readOnly, destructive, idempotent bool
}

// deviceRule ends the description of every tool that acts on a device: they
// all take one the same way, and an agent should never have to guess.
const deviceRule = "device names the paired device to act on (see list_devices); leave it out only when exactly one device is paired."

func (t tool) define() *mcp.Tool {
	return &mcp.Tool{
		Name:        t.name,
		Description: t.description + "\n\n" + deviceRule,
		Annotations: &mcp.ToolAnnotations{
			// All four are set, because some clients want each of them
			// explicit. Nothing here is a closed domain: these tools act on
			// devices somewhere on a network, on whatever they find there.
			ReadOnlyHint:    t.readOnly,
			DestructiveHint: ptr(t.destructive),
			IdempotentHint:  t.idempotent,
			OpenWorldHint:   ptr(true),
		},
	}
}

func ptr[T any](v T) *T { return &v }

// add binds fn, a tool's body, to srv under t's name. fn returns the tool's
// data, or an error for the agent; add wraps it in the envelope and, for an
// error, in MCP's tool error.
func add[In, Data any](srv *mcp.Server, s *server, t tool, fn func(ctx context.Context, s *server, in In) (Data, error)) {
	mcp.AddTool(srv, t.define(), func(ctx context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, envelope[Data], error) {
		return call(s, ctx, in, fn)
	})
}

// deviceArg is how every tool that acts on a device is told which one.
type deviceArg struct {
	Device string `json:"device,omitempty" jsonschema:"the paired device to act on; required unless exactly one device is paired"`
}

// device settles which device a call is about: the one it names, or the only
// one paired when it names none.
func (s *server) device(name string) (string, error) {
	if name != "" {
		if _, err := s.client.Device(name); err != nil {
			e := client.AsError(err)
			e.Hint = pairedHint(s.client)
			return "", e
		}
		return name, nil
	}
	devices := s.client.Devices()
	switch len(devices) {
	case 1:
		return devices[0].Name, nil
	case 0:
		return "", &client.Error{Code: client.ErrDeviceNotFound, Message: "no device is paired yet", Hint: pairedHint(s.client)}
	}
	return "", &client.Error{
		Code:    client.ErrInvalid,
		Message: "several devices are paired, so the device argument is required",
		Hint:    pairedHint(s.client),
	}
}

// pairedHint names the paired devices, or says how to pair one, for an error
// that is about which device was meant.
func pairedHint(c *client.Client) string {
	devices := c.Devices()
	if len(devices) == 0 {
		return "no device is paired yet: on the device run `tailpaw agent pair`, and here `tailpaw add --lan` or `tailpaw add '<pairing string>'`"
	}
	names := make([]string, len(devices))
	for i, d := range devices {
		names[i] = d.Name
	}
	verb := "the paired device is "
	if len(names) > 1 {
		verb = "the paired devices are "
	}
	return verb + strings.Join(names, ", ")
}

// onDevice runs fn on a live connection to the device a call names.
func (s *server) onDevice(ctx context.Context, name string, fn func(*client.Session) error) error {
	device, err := s.device(name)
	if err != nil {
		return err
	}
	return s.pool.Do(ctx, device, fn)
}

// invalid rejects what a call asked for.
func invalid(format string, args ...any) error {
	return refused("", format, args...)
}

// refused is invalid with a hint, for an argument that cannot work as given.
func refused(hint, format string, args ...any) error {
	return &client.Error{Code: client.ErrInvalid, Message: fmt.Sprintf(format, args...), Hint: hint}
}

// maxWrite is the most one call may write to a task's input or to a file.
// The device's protocol caps a frame at 1 MiB and base64 makes data a third
// larger, so more than this could not even be sent; a file that big goes
// with upload.
const maxWrite = 512 << 10

// content is the bytes a call writes, from its data (text) or data_base64
// argument. An empty content is allowed: it truncates a file.
func content(data, dataBase64 string) ([]byte, error) {
	switch {
	case data != "" && dataBase64 != "":
		return nil, invalid("give either data or data_base64, not both")
	case dataBase64 != "":
		b, err := decodeBase64(dataBase64)
		if err != nil {
			return nil, invalid("data_base64 is not base64: %v", err)
		}
		data = string(b)
	}
	if len(data) > maxWrite {
		return nil, refused("upload sends a whole file; write_file is for content that fits in a call",
			"%d bytes is over the %d KiB a call may write", len(data), maxWrite>>10)
	}
	return []byte(data), nil
}

// decodeBase64 reads base64 in any of its four usual alphabets and paddings:
// what an agent produces is not always the standard one.
func decodeBase64(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("not valid base64")
}

// encodeBase64 is the standard form, with padding.
func encodeBase64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

// seconds turns an optional argument in seconds into a duration. A missing
// argument is def.
func seconds(arg *float64, def time.Duration) time.Duration {
	if arg == nil {
		return def
	}
	return time.Duration(*arg * float64(time.Second))
}

// nonNegative rejects a negative number of seconds, which the device would
// only refuse after a round trip.
func nonNegative(name string, arg *float64) error {
	if arg != nil && *arg < 0 {
		return refused("leave "+name+" out for the default, or give 0 or more", "%s must not be negative", name)
	}
	return nil
}
