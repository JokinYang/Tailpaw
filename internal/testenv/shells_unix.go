//go:build unix

package testenv

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// shells keeps the zsh that tests may start, on a terminal or for a
// command, from the user's own files of settings, and so from the history
// they name.
//
// zsh reads those files from ZDOTDIR. A directory without them leaves the
// shell the bare one, and where it keeps its history is then the
// environment's to say, which for a terminal is shellrun.Interactive's
// HISTFILE of nothing. A profile of the user's, a framework such as
// oh-my-zsh, would name a file of its own after that and have the last
// word. Their caches are left alone as well.
//
// bash and sh find their files through HOME, which is not touched: what
// they would keep is HISTFILE's to say.
func shells() {
	if os.Getenv("ZDOTDIR") != "" {
		return // set for a reason, on this machine or by this test run
	}
	// One directory, made the first time and used by every run after: a
	// new one each time left a directory behind for every test binary that
	// ever ran. It is used only while it is this user's own, closed to
	// everyone else and without a file zsh reads as it starts: on a
	// machine others have accounts on, one of them could make it first, or
	// put a file in it between two runs. It may hold a completion cache,
	// .zcompdump, which a shell that ran before left (Ubuntu's own zshrc
	// writes one), and which is nothing to the next one. Otherwise a fresh
	// one is taken.
	dir := filepath.Join(os.TempDir(), "tailpaw-test-zdotdir-"+strconv.Itoa(os.Getuid()))
	if err := os.MkdirAll(dir, 0o700); err != nil || !usable(dir) {
		fresh, err := os.MkdirTemp("", "tailpaw-test-zdotdir-")
		if err != nil {
			return
		}
		dir = fresh
	}
	os.Setenv("ZDOTDIR", dir) //nolint:errcheck // a test environment, where it cannot fail
}

// usable reports whether dir is a directory of this user's own that nobody
// else can get into, and holds no file zsh would read as it starts.
func usable(dir string) bool {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return false
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(owner.Uid) != uint64(os.Getuid()) {
		return false
	}
	return !readsZshFiles(dir)
}

// readsZshFiles reports whether dir cannot be listed or holds a file zsh
// would read as it starts: any of .zshenv, .zprofile, .zshrc, .zlogin and
// .zlogout, and whatever else begins like one.
func readsZshFiles(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return true
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".zsh") || name == ".zprofile" || name == ".zlogin" || name == ".zlogout" {
			return true
		}
	}
	return false
}
