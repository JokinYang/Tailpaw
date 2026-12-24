//go:build !windows && !linux && !darwin

package agentinstall

// No backends here. New refuses a platform that is none of Windows,
// Linux and macOS before it looks one up, and a build for this platform keeps the
// package compiling.
