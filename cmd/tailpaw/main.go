// Command tailpaw is Tailpaw's single binary: `tailpaw agent …` runs on the
// remote device, everything else runs on the AI agent's host.
package main

import (
	"fmt"
	"os"

	"tailpaw/internal/tunnel"
)

// Kept as a value so the linker retains the tunnel package in size
// measurements of the M0 scaffold.
var _ = tunnel.SynthesizeAddr

func main() {
	fmt.Fprintln(os.Stdout, "tailpaw", tunnel.Version)
}
