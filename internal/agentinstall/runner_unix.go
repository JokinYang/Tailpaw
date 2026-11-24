//go:build !windows

package agentinstall

import "syscall"

func hiddenSysProcAttr() *syscall.SysProcAttr { return nil }

func decodeOutput(b []byte) string { return string(b) }
