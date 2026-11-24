//go:build !windows

package agent

import "tailpaw/internal/protocol"

// codePages returns the console's code pages. Windows has them; elsewhere
// text is UTF-8 and both are zero.
func codePages() protocol.CodePage { return protocol.CodePage{} }
