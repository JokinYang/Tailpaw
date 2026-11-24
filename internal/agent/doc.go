// Package agent assembles the device side of Tailpaw: the SSH server, the
// task registry, the enrolled clients and the audit log, and the tunnels
// that make it reachable from other networks.
//
// The "tailpaw" SSH subsystem is its RPC surface (internal/protocol): every
// command an AI agent runs on the device is a task started through it.
package agent
