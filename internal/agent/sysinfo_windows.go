//go:build windows

package agent

import (
	"strconv"

	"golang.org/x/sys/windows/registry"
	"tailpaw/internal/protocol"
)

// codePages returns the system's OEM and ANSI code pages, which decide
// what the bytes of a command's output mean.
func codePages() protocol.CodePage {
	var cp protocol.CodePage
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Nls\CodePage`, registry.QUERY_VALUE)
	if err != nil {
		return cp
	}
	defer k.Close()
	if v, _, err := k.GetStringValue("OEMCP"); err == nil {
		cp.OEM, _ = strconv.Atoi(v)
	}
	if v, _, err := k.GetStringValue("ACP"); err == nil {
		cp.ANSI, _ = strconv.Atoi(v)
	}
	return cp
}
