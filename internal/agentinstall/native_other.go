//go:build !windows && !linux

package agentinstall

// No backends here. New refuses a platform that is neither Windows nor
// Linux before it looks one up, and a build for this platform keeps the
// package compiling.
