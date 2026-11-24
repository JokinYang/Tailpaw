// Package protocol is the wire protocol of Tailpaw's "tailpaw" SSH
// subsystem: JSON-RPC 2.0, one message per line in UTF-8, over a single
// full-duplex channel.
//
// Both ends of a channel use the same Conn. It serves the other end's
// requests through handlers and makes requests of its own with Call, and
// the two mix freely on one connection.
//
// Output crosses the wire as the raw bytes the process wrote, base64 in
// JSON. Turning them into text happens on the local side only, so a byte
// offset means the same thing at both ends and no encoding guess can
// invalidate it.
//
// A server:
//
//	conn := protocol.NewConn(sess)
//	conn.Handle(protocol.MethodPing, func(ctx context.Context, _ json.RawMessage) (any, error) {
//		return protocol.PingResult{ServerTime: time.Now(), Protocol: protocol.Version}, nil
//	})
//	err := conn.Serve(ctx)
//
// A client:
//
//	conn := protocol.NewConn(ch)
//	var info protocol.DeviceInfo
//	err := conn.Call(ctx, protocol.MethodDeviceInfo, nil, &info)
package protocol

import (
	"errors"
	"fmt"
)

// Version is the wire protocol version, reported by ping. It changes only
// when a message stops meaning what it used to.
const Version = 1

// The standard JSON-RPC 2.0 error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
)

// Tailpaw's own error codes. They are positive, away from the range
// JSON-RPC reserves.
const (
	CodeTaskNotFound    = 1001
	CodeTooManyTasks    = 1002
	CodeForbidden       = 1003 // e.g. device.enroll outside a pairing-code session
	CodePairingRequired = 1004
	CodeSpawnError      = 1005
	CodeUnsupported     = 1006 // e.g. terminals on a platform without them
)

// Error is the error object of a response. A handler returns one to choose
// the code its caller sees; Call returns the one the other end sent.
type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	// Data carries what the code needs to explain itself, such as the id
	// of the task that was not found.
	Data any `json:"data,omitempty"`
}

// Error returns "rpc error <code>: <message>".
func (e *Error) Error() string {
	return fmt.Sprintf("rpc error %d: %s", e.Code, e.Message)
}

// NewError builds an Error with a formatted message.
func NewError(code int, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// ErrClosed is what Call returns once the conn has ended, whether Close was
// called, a write failed or the other end went away.
var ErrClosed = errors.New("protocol: connection closed")
