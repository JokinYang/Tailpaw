//go:build windows

package cli

import (
	"os"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

// rawTerminal puts in in raw mode, so that every key reaches the device
// as it is typed, and has out take the escape sequences the device draws
// with. It returns what puts both back.
func rawTerminal(in, out *os.File) (func(), error) {
	state, err := term.MakeRaw(int(in.Fd()))
	if err != nil {
		return nil, err
	}
	wasVT, _ := virtualTerminal(out, true)
	// A terminal that cannot take the sequences draws them as text. The
	// session still works; it only looks wrong on it.
	return func() {
		term.Restore(int(in.Fd()), state) //nolint:errcheck // putting it back is all there is to do
		virtualTerminal(out, wasVT)       //nolint:errcheck // what it was
	}, nil
}

// virtualTerminal turns the terminal's handling of escape sequences on or
// off, and reports whether it was on.
func virtualTerminal(out *os.File, on bool) (bool, error) {
	h := windows.Handle(out.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return false, err
	}
	was := mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0
	if on {
		mode |= windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
	} else {
		mode &^= windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
	}
	return was, windows.SetConsoleMode(h, mode)
}

// terminalSize is the terminal's size in columns and rows.
func terminalSize(in *os.File) (cols, rows int, err error) {
	return term.GetSize(int(in.Fd()))
}

// watchTerminalSize reports the terminal's size on resizes whenever it
// changes, until stop closes. Windows tells nobody when its console is
// resized, so the size is asked for now and then. A change that follows
// while the reader is busy replaces the one before it: only the latest
// size matters.
func watchTerminalSize(in *os.File, resizes chan<- [2]int, stop <-chan struct{}) {
	last := [2]int{-1, -1}
	ticker := time.NewTicker(resizePoll)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
		w, h, err := terminalSize(in)
		if err != nil || w <= 0 || h <= 0 || [2]int{w, h} == last {
			continue
		}
		last = [2]int{w, h}
		select {
		case resizes <- last:
		case <-stop:
			return
		default:
		}
	}
}
