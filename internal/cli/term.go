package cli

import (
	"fmt"
	"io"
	"os"
)

// localTerminal is the person's terminal while an interactive session runs
// on it: in raw mode if there is one, and watched for its size.
type localTerminal struct {
	cols, rows int
	// resizes receives the terminal's size each time it changes, until
	// close.
	resizes chan [2]int
	restore func()
	stop    chan struct{}
	closed  bool
}

// enterLocalTerminal prepares in and out for an interactive session and
// returns the terminal, with its size. When either is not a real
// terminal, as in a test, nothing is changed: bytes go through as they
// are, and no size is reported.
func (st *state) enterLocalTerminal(in io.Reader, out io.Writer) (*localTerminal, error) {
	l := &localTerminal{cols: 80, rows: 24, resizes: make(chan [2]int, 1), stop: make(chan struct{})}
	inFile, inOK := in.(*os.File)
	outFile, outOK := out.(*os.File)
	if !inOK || !outOK {
		return l, nil
	}
	restore, err := rawTerminal(inFile, outFile)
	if err != nil {
		return nil, fmt.Errorf("this terminal cannot be put in raw mode: %w", err)
	}
	l.restore = restore
	if w, h, err := terminalSize(inFile); err == nil && w > 0 && h > 0 {
		l.cols, l.rows = w, h
	}
	go watchTerminalSize(inFile, l.resizes, l.stop)
	return l, nil
}

// close puts the terminal back and stops watching its size. It is safe to
// call more than once: the terminal may have been put back as soon as the
// session ended, and again by the caller on its way out.
func (l *localTerminal) close() {
	if l.closed {
		return
	}
	l.closed = true
	close(l.stop)
	if l.restore != nil {
		l.restore()
		l.restore = nil
	}
	// The device's last line has no line end of its own to speak of.
	l.resizes = nil
}
