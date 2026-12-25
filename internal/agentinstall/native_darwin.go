//go:build darwin

package agentinstall

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
)

// The macOS backend: what only this host can provide.

func init() {
	backendsFor["darwin"] = func(in *Installer) {
		in.elevated = rootElevated
		in.uid = os.Getuid()
		in.makeServiceDir = func(dir string) error { return makeDaemonDir(dir, in.opts.ServiceUser) }
	}
}

// rootElevated is the whole of privilege here: root may change the system,
// and nobody else may.
func rootElevated() (bool, error) { return os.Geteuid() == 0, nil }

// makeDaemonDir makes the directory a LaunchDaemon keeps its data in, for
// the account it runs as alone. launchd makes none, and with a UserName of
// its own the agent could not.
func makeDaemonDir(dir, account string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// What is there may be anyone's idea: a link would hand over whatever
	// it points at.
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	uid, gid := 0, 0
	if account != "" {
		u, err := user.Lookup(account)
		if err != nil {
			return err
		}
		if uid, err = strconv.Atoi(u.Uid); err != nil {
			return err
		}
		if gid, err = strconv.Atoi(u.Gid); err != nil {
			return err
		}
	}
	if err := os.Chown(dir, uid, gid); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}
