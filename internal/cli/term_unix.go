//go:build !windows

package cli

import (
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"
)

// rawTerminal puts in in raw mode, so that every key reaches the device
// as it is typed, and returns what puts it back. The escape sequences the
// device draws with are a terminal's own here, and need nothing turned on.
func rawTerminal(in, _ *os.File) (func(), error) {
	state, err := term.MakeRaw(int(in.Fd()))
	if err != nil {
		return nil, err
	}
	return func() { term.Restore(int(in.Fd()), state) }, nil //nolint:errcheck // putting it back is all there is to do
}

// terminalSize is the terminal's size in columns and rows.
func terminalSize(in *os.File) (cols, rows int, err error) {
	return term.GetSize(int(in.Fd()))
}

// watchTerminalSize reports the terminal's size on resizes whenever it
// changes, until stop closes. The kernel says when it changes.
func watchTerminalSize(in *os.File, resizes chan<- [2]int, stop <-chan struct{}) {
	changed := make(chan os.Signal, 1)
	signal.Notify(changed, syscall.SIGWINCH)
	defer signal.Stop(changed)
	for {
		select {
		case <-stop:
			return
		case <-changed:
		}
		w, h, err := terminalSize(in)
		if err != nil || w <= 0 || h <= 0 {
			continue
		}
		select {
		case resizes <- [2]int{w, h}:
		case <-stop:
			return
		default:
		}
	}
}
