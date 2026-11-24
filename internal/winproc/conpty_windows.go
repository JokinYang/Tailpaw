//go:build windows

package winproc

import (
	"fmt"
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
	hpc     windows.Handle
	mu      sync.Mutex // guards hpc and closed: Resize races Close
	closed  bool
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

// Close releases everything: the pseudoconsole first, so that a reader of
// the output pipe sees EOF, then the pipes we still hold.
func (c *conPTY) Close() {
	c.mu.Lock()
	if !c.closed {
		windows.ClosePseudoConsole(c.hpc)
		c.closed = true
	}
	c.mu.Unlock()
	c.inWrite.Close()
	c.outRead.Close()
}
