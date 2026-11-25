//go:build unix

package testenv

import (
	"os"
	"path/filepath"
	"testing"
)

// TestUsable is what the one directory has to be to be used again: this
// user's own, closed to others, and without a file zsh reads as it starts.
func TestUsable(t *testing.T) {
	// A directory of this test's own, closed to everyone else as the one
	// is made: what a test's temporary directory comes as is not that.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if !usable(dir) {
		info, _ := os.Lstat(dir)
		t.Fatalf("a directory of this test's own, closed to others, is not usable: %v (mode %v)", dir, info.Mode())
	}
	// A completion cache is nothing to the next shell.
	cache := filepath.Join(dir, ".zcompdump")
	if err := os.WriteFile(cache, []byte("#dump"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !usable(dir) {
		t.Errorf("a directory with a completion cache in it is not usable")
	}
	// A file zsh would read as it starts is.
	for _, name := range []string{".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout", ".zshrc.pre-oh-my-zsh"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("# something of someone's"), 0o600); err != nil {
			t.Fatal(err)
		}
		if usable(dir) {
			t.Errorf("a directory with %s in it is usable", name)
		}
		os.Remove(path) //nolint:errcheck // this test's own
	}
	// Open to others.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if usable(dir) {
		t.Errorf("a directory others can read is usable")
	}
	os.Chmod(dir, 0o700) //nolint:errcheck // this test's own
	// A link to one is not one.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if usable(link) {
		t.Errorf("a link to a usable directory is usable")
	}
	// Nor is what is not there, or a file.
	if usable(filepath.Join(dir, "nowhere")) {
		t.Errorf("a directory that is not there is usable")
	}
	if usable(cache) {
		t.Errorf("a file is usable")
	}
}
