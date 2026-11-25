//go:build windows

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// ErrAlreadyRunning is what Run reports when another agent serves the
// same data directory.
var ErrAlreadyRunning = errors.New("another agent is already running with this data directory")

// acquireLock makes sure no other agent serves dataDir. The lock is a
// named mutex, which Windows closes by itself if the agent dies: a lock
// file would stay behind and keep the agent from starting again.
func acquireLock(dataDir string) (release func(), err error) {
	sum := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(dataDir))))
	name, _ := windows.UTF16PtrFromString(`Local\tailpaw-agent-` + hex.EncodeToString(sum[:16]))
	handle, err := windows.CreateMutex(nil, false, name)
	if err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			windows.CloseHandle(handle)
			return nil, ErrAlreadyRunning
		}
		return nil, fmt.Errorf("agent: single-instance lock: %w", err)
	}
	return func() { windows.CloseHandle(handle) }, nil
}
