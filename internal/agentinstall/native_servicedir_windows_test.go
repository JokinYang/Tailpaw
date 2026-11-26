package agentinstall

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The real makeServiceDir, on a temporary directory of this test's own. It
// sets an access list that keeps every account but two out, which takes an
// administrator to keep any right to what is inside: the test is skipped
// unless the process is elevated.

// fileAllAccess is FILE_ALL_ACCESS, what SDDL spells FA.
const fileAllAccess = 0x1F01FF

// access describes who may do anything with path, by security identifier;
// whether the entries that say so pass the right on to what is put inside
// path; and whether the access list takes nothing over from above.
func access(t *testing.T, path string) (full []string, passOn, protected bool) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("the access list of %s: %v", path, err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	passOn = true
	if dacl == nil {
		return []string{"everyone"}, true, control&windows.SE_DACL_PROTECTED != 0 // no list: anyone may do anything
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Errorf("%s: an entry of another kind, for %s (%d)", path, sid, ace.Header.AceType)
			continue
		}
		if ace.Mask&fileAllAccess == 0 {
			continue // something narrower than everything
		}
		full = append(full, sid)
		if want := byte(windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE); ace.Header.AceFlags&want != want {
			passOn = false
		}
	}
	slices.Sort(full)
	return full, passOn, control&windows.SE_DACL_PROTECTED != 0
}

func TestNativeMakeServiceDir(t *testing.T) {
	if elevated, err := tokenElevated(); err != nil || !elevated {
		t.Skip("the directory it makes is for SYSTEM and administrators alone: run from an administrator")
	}
	// S-1-5-18 is SYSTEM; S-1-5-32-544 is the Administrators.
	only := []string{"S-1-5-18", "S-1-5-32-544"}

	base := t.TempDir()
	made := filepath.Join(base, "ProgramData-like", "tailpaw", "agent")
	if err := makeServiceDir(made); err != nil {
		t.Fatalf("makeServiceDir: %v", err)
	}
	if full, passOn, protected := access(t, made); !protected || !passOn || !slices.Equal(full, only) {
		t.Errorf("the directory gives everything to %v (passing it on %v, protected %v), want %v and nobody else, passed on, nothing inherited", full, passOn, protected, only)
	}
	// What the service writes there is nobody else's to read either, since
	// the entries pass on; and an administrator can still write, as the
	// installing one must be able to.
	inside := filepath.Join(made, "identity.json")
	if err := os.WriteFile(inside, []byte("keys"), 0o600); err != nil {
		t.Fatalf("writing inside the directory, as an administrator: %v", err)
	}
	if full, _, _ := access(t, inside); !slices.Equal(full, only) {
		t.Errorf("what the service writes gives everything to %v, want %v alone", full, only)
	}

	// A directory that is there is somebody's: left as it was.
	kept := filepath.Join(base, "kept")
	if err := os.Mkdir(kept, 0o700); err != nil {
		t.Fatal(err)
	}
	before, beforePassOn, beforeProtected := access(t, kept)
	if err := makeServiceDir(kept); err != nil {
		t.Fatalf("makeServiceDir of a directory that is there: %v", err)
	}
	if full, passOn, protected := access(t, kept); !slices.Equal(full, before) || passOn != beforePassOn || protected != beforeProtected {
		t.Errorf("a directory that was there was changed: %v (%v, %v) became %v (%v, %v)",
			before, beforePassOn, beforeProtected, full, passOn, protected)
	}
	// And what is not a directory is refused.
	if err := makeServiceDir(inside); err == nil {
		t.Error("a file was taken for the directory")
	}
}
