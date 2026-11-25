//go:build windows

package winproc

import (
	"fmt"
	"io"
	"os"
	"sync"

	"golang.org/x/sys/windows"
)

var procCreatePseudoConsole = kernel32.NewProc("CreatePseudoConsole")

// conPTY is a Windows pseudoconsole with one process attached to it.
//
// Adapted from tailcat's tailcat_ssh_windows.go.
// Copyright (c) Tailscale Inc & contributors, BSD-3-Clause.
type conPTY struct {
	inWrite *os.File // the attached process reads its input from here
	outRead *os.File // the attached process's output
	// outTaken says a caller holds the output and reads it to the end,
	// and so is the one to close it; see output.
	outTaken bool
	hpc      windows.Handle
	mu       sync.Mutex // guards hpc, closed and outTaken: Resize and output race Close
	closed   bool
}

// newConPTY creates a pseudoconsole of the given size.
func newConPTY(o *ConsoleOptions) (*conPTY, error) {
	if !conPTYAvailable() {
		return nil, fmt.Errorf("winproc: no pseudoconsole on this Windows version")
	}
	cols, rows := o.Cols, o.Rows
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	inRead, inWrite, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("winproc: pseudoconsole input pipe: %w", err)
	}
	outRead, outWrite, err := os.Pipe()
	if err != nil {
		inRead.Close()
		inWrite.Close()
		return nil, fmt.Errorf("winproc: pseudoconsole output pipe: %w", err)
	}

	var hpc windows.Handle
	err = windows.CreatePseudoConsole(
		windows.Coord{X: int16(cols), Y: int16(rows)},
		windows.Handle(inRead.Fd()),
		windows.Handle(outWrite.Fd()),
		0, &hpc)
	// The pseudoconsole duplicates the handles it needs, so our copies of
	// its two pipe ends are closed here regardless of error.
	inRead.Close()
	outWrite.Close()
	if err != nil {
		inWrite.Close()
		outRead.Close()
		return nil, fmt.Errorf("winproc: CreatePseudoConsole: %w", err)
	}
	return &conPTY{inWrite: inWrite, outRead: outRead, hpc: hpc}, nil
}

// Resize changes the pseudoconsole's dimensions. It is a no-op after Close.
func (c *conPTY) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return fmt.Errorf("winproc: pseudoconsole size %dx%d is empty", cols, rows)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	return windows.ResizePseudoConsole(c.hpc, windows.Coord{X: int16(cols), Y: int16(rows)})
}

// Close releases everything: the pseudoconsole first, then the input pipe
// we still hold. The output pipe is left to whoever reads it, see output.
// If nobody ever took the output, there is no reader to close it, and it
// is closed here.
func (c *conPTY) Close() {
	c.mu.Lock()
	if !c.closed {
		// Closing the pseudoconsole ends its console host, but only once
		// the host has written everything the programs on the console
		// produced: the host's last words come after the program exits,
		// and this call is what waits for them. What was written stays
		// readable until the reader has drained the pipe and seen its end.
		windows.ClosePseudoConsole(c.hpc)
		c.closed = true
	}
	outRead := c.outRead
	if c.outTaken {
		outRead = nil
	}
	c.mu.Unlock()
	c.inWrite.Close()
	if outRead != nil {
		outRead.Close()
	}
}

// output is the caller's end of the console's output: the read end of the
// pipe, which closes itself once it has been read to the end. Taking it
// makes the caller responsible for reading it: the pipe is not closed
// under a reader, which would take the tail of the output with it.
func (c *conPTY) output() io.ReadCloser {
	c.mu.Lock()
	c.outTaken = true
	c.mu.Unlock()
	return &consoleOutput{f: c.outRead}
}

// consoleOutput is the output pipe's read end, which closes itself at the
// end of the stream or on any error, since nothing can follow either.
type consoleOutput struct {
	f       *os.File
	once    sync.Once
	closeEr error
}

// Read is the pipe's read. The handle is closed with the error, so that
// a reader that reads until the end leaves nothing behind.
func (o *consoleOutput) Read(p []byte) (int, error) {
	n, err := o.f.Read(p)
	if err != nil {
		o.Close() //nolint:errcheck // the stream is over either way
	}
	return n, err
}

// Close closes the pipe's read end. It is safe to call more than once.
func (o *consoleOutput) Close() error {
	o.once.Do(func() { o.closeEr = o.f.Close() })
	return o.closeEr
}
