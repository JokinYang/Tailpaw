package agentinstall

import "testing"

// nativeReads is the Windows part of TestManualNativeReads: the token, the
// registry and the service manager, each asked a question that changes
// nothing.
func nativeReads(t *testing.T) {
	t.Helper()
	elevated, err := tokenElevated()
	t.Logf("elevated: %v (err %v)", elevated, err)
	value, exists, err := (regRunKey{}).Get(Name)
	t.Logf("Run value: exists=%v value=%q err=%v", exists, value, err)
	st, err := (scmServices{}).Status(Name)
	t.Logf("service: %+v err=%v", st, err)
}
