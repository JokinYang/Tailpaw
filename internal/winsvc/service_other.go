//go:build !windows

package winsvc

import (
	"context"
	"errors"
)

// InService is always false: there is no Windows service manager here.
func InService() bool { return false }

// Run cannot run a Windows service here. It is not reached: InService is
// false, and `agent run` runs in the foreground.
func Run(string, func(string, ...any), func(context.Context, func()) error) error {
	return errors.New("winsvc: this is not Windows, where a service manager would start it")
}
