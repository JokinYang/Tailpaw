//go:build !windows

package tasks

// consoleSupported reports whether a task can be attached to a terminal
// on this platform. Terminals on Unix arrive with the PTY work.
const consoleSupported = false
