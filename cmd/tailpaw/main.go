// Command tailpaw is Tailpaw's single binary: `tailpaw agent …` runs on the
// remote device, everything else runs where the AI agent is.
package main

import (
	"context"
	"fmt"
	"os"

	"tailpaw/internal/cli"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "dev"

func main() {
	err := cli.Execute(context.Background(), cli.Options{
		Version: version,
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
	}, os.Args[1:])
	if err != nil && err.Error() != "" {
		fmt.Fprintf(os.Stderr, "tailpaw: %v\n", err)
	}
	if err != nil {
		os.Exit(1)
	}
}
