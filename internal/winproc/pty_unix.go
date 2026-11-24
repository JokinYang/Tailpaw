//go:build !windows

package winproc

import (
	"fmt"
	"os"
	"os/exec"
	"unsafe"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

// startOnConsole starts cmd on a new pseudo-terminal of the size o asks for
// and returns the master side, the parent's end: what is written to it is the
// child's input, and what is read from it is the child's output. The slave
// side becomes the controlling terminal and the standard streams of the
// child. The caller has already asked for a new session.
func startOnConsole(cmd *exec.Cmd, o *ConsoleOptions) (*os.File, error) {
	master, slave, err := openPty()
	if err != nil {
		return nil, fmt.Errorf("winproc: opening pseudo-terminal: %w", err)
	}
	// The child gets its own copy of the slave, and ours has to go as soon
	// as it has: while the parent holds the slave open, the terminal does not
	// close when the child exits, and a reader of the master never sees the
	// end of the output.
	defer slave.Close() //nolint:errcheck // the child's copy is what matters

	cols, rows := o.Cols, o.Rows
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	// Sized before the child starts, so it finds its terminal at that size
	// from its first moment.
	if err := setWinsize(master, cols, rows); err != nil {
		master.Close() //nolint:errcheck // the error of the size is the one to report
		return nil, fmt.Errorf("winproc: sizing pseudo-terminal: %w", err)
	}

	// Setctty makes the slave, the child's standard input, the controlling
	// terminal of the new session. Without it a shell has no job control and
	// a program cannot reopen /dev/tty.
	cmd.SysProcAttr.Setctty = true
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	if err := cmd.Start(); err != nil {
		master.Close() //nolint:errcheck // the start error is the one to report
		return nil, err
	}
	return master, nil
}

// openPty returns a new pseudo-terminal whose master is a file os keeps in
// non-blocking mode. That mode is the one thing the console cannot do
// without: the read deadline of ConsoleOut and its release by Close both come
// from the poller, which only serves files in it.
//
// pty.Open's master is not such a file. The ioctls it runs on the master go
// through File.Fd, which puts a file into blocking mode for good (the flag
// poll.FD keeps for that never goes back). So that master serves for its
// descriptor only, which a fresh File takes over.
func openPty() (master, tty *os.File, err error) {
	master, tty, err = pty.Open()
	if err != nil {
		return nil, nil, err
	}
	defer master.Close() //nolint:errcheck // the duplicate below is the one that is kept

	conn, err := master.SyscallConn()
	if err != nil {
		tty.Close() //nolint:errcheck // the error of the master is the one to report
		return nil, nil, fmt.Errorf("winproc: pseudo-terminal master: %w", err)
	}
	// Close-on-exec, or every child would inherit the master next to its
	// slave: os.StartProcess passes only the standard streams, and what else
	// survives into the child is exactly what lacks the flag.
	var dup int
	err = conn.Control(func(fd uintptr) {
		newfd, e := unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
		if e != nil {
			err = e
			return
		}
		dup = int(newfd)
		err = unix.SetNonblock(dup, true)
	})
	if err != nil {
		tty.Close() //nolint:errcheck // the error of the master is the one to report
		return nil, nil, fmt.Errorf("winproc: pseudo-terminal master: %w", err)
	}
	// os.NewFile finds the descriptor non-blocking and makes the file a
	// pollable one.
	return os.NewFile(uintptr(dup), master.Name()), tty, nil
}

// setWinsize sets the size of the terminal f is one end of.
//
// It goes through SyscallConn rather than through File.Fd, as pty.Setsize
// does. Whether Fd switches a file to blocking mode depends on how os made
// the file (openPty says what that costs), and the deadlines of ConsoleOut
// and its release by Close rest on the master staying non-blocking.
// SyscallConn also refuses a descriptor that is being closed, so a Resize
// racing Close cannot reach one the system has handed to something else.
func setWinsize(f *os.File, cols, rows int) error {
	// Both fields of the kernel's winsize are 16 bits; a larger request
	// would wrap around instead.
	if cols > 0xffff || rows > 0xffff {
		return fmt.Errorf("winproc: terminal size %dx%d is too large", cols, rows)
	}
	conn, err := f.SyscallConn()
	if err != nil {
		return err
	}
	// pty.Winsize rather than unix.Winsize: the layout is the kernel's
	// everywhere, while the field names of the latter are not.
	ws := pty.Winsize{Rows: uint16(rows), Cols: uint16(cols)}
	var ioctlErr error
	err = conn.Control(func(fd uintptr) {
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, unix.TIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))
		if errno != 0 {
			ioctlErr = errno
		}
	})
	if err != nil {
		return err
	}
	return ioctlErr
}
