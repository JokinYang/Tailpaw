//go:build linux

package agentinstall

import "os"

// The Linux backend: what only this host can provide.

func init() {
	backendsFor["linux"] = func(in *Installer) {
		in.elevated = rootElevated
	}
}

// rootElevated is the whole of privilege on Linux: root may change the
// system, and nobody else may.
func rootElevated() (bool, error) { return os.Geteuid() == 0, nil }
