//go:build !windows

package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ErrAlreadyRunning is what Run reports when another agent serves the
// same data directory.
var ErrAlreadyRunning = errors.New("another agent is already running with this data directory")

// lockFile is the lock file's name in the data directory.
const lockFile = "agent.lock"

// acquireLock makes sure no other agent serves dataDir, with an exclusive
// lock on a file there. The kernel drops the lock when the agent dies,
// whichever way it dies, so the file is no obstacle to starting again.
func acquireLock(dataDir string) (release func(), err error) {
	f, err := os.OpenFile(filepath.Join(dataDir, lockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("agent: single-instance lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrAlreadyRunning
		}
		return nil, fmt.Errorf("agent: single-instance lock: %w", err)
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:errcheck // releasing
		f.Close()                                   //nolint:errcheck
	}, nil
}
