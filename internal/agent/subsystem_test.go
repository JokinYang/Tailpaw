package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"tailpaw/internal/client"
	"tailpaw/internal/protocol"
)

// paramsFor is something to send a method that is to be refused: enough
// for the request to be well formed, so that what refuses it is the
// session and not the parameters.
func paramsFor(method string) any {
	switch method {
	case protocol.MethodDevicePairOpen:
		return protocol.PairOpenRequest{Minutes: 5}
	case protocol.MethodTaskStart:
		return protocol.TaskStartRequest{Command: "echo no", Shell: cmdShell()}
	case protocol.MethodPtyOpen:
		return protocol.PtyOpenRequest{Command: "echo no", Shell: cmdShell()}
	}
	return protocol.TaskGetRequest{ID: "none"}
}

// codeOf is the application error code of a call, or 0 when it succeeded.
func codeOf(err error) int {
	var rpcErr *protocol.Error
	if errors.As(err, &rpcErr) {
		return rpcErr.Code
	}
	return 0
}

// TestPairingCodeSessionCannotActOnDevice is the pairing code's whole
// worth: a session it authenticates may look at the device and enroll a
// key, and nothing else. The code is six digits shown on the device's
// console, which is not a thing anyone should be able to run commands
// with; every method that acts on the device refuses such a session.
func TestPairingCodeSessionCannotActOnDevice(t *testing.T) {
	a := startAgent(t, nil)
	codeStr, _ := a.clients.OpenPairing(10*time.Minute, 5*time.Minute)
	conn, closeConn := dial(t, a, codeAuth(codeStr), "new-laptop")
	defer closeConn()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// What it may do.
	rpc[protocol.PingRequest, protocol.PingResult](t, conn, protocol.MethodPing, protocol.PingRequest{})
	info := rpc[protocol.DeviceInfoRequest, protocol.DeviceInfo](t, conn, protocol.MethodDeviceInfo, protocol.DeviceInfoRequest{})
	if info.PairedAs != "" {
		t.Errorf("a pairing-code session is authenticated as %q", info.PairedAs)
	}

	// What it may not. Every method the subsystem answers is either one
	// of the three above or one of these, so nothing is left untried.
	for _, m := range inDeviceMethods {
		var res json.RawMessage
		err := conn.Call(ctx, m, paramsFor(m), &res)
		if got := codeOf(err); got != protocol.CodeForbidden {
			t.Errorf("%s from a pairing-code session: code %d, error %v; want %d (forbidden)", m, got, err, protocol.CodeForbidden)
		}
		if res != nil {
			t.Errorf("%s from a pairing-code session answered %s", m, res)
		}
	}
	if tasks := a.tasks.List(); len(tasks) != 0 {
		t.Errorf("a pairing-code session started a task: %+v", tasks)
	}
	if !a.clients.PairingWindowOpen() {
		t.Error("a refused call had a side effect on the pairing window")
	}
}

// TestTaskCloseInput is the other end of a task's stdin: a program that
// reads its input to the end is released by it.
func TestTaskCloseInput(t *testing.T) {
	a := startAgent(t, nil)
	conn, closeConn := dial(t, a, ssh.PublicKeys(enroll(t, a, "laptop")), "alice")
	defer closeConn()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// The default shell on each platform reads a line and echoes it.
	started := rpc[protocol.TaskStartRequest, protocol.TaskStartResult](t, conn, protocol.MethodTaskStart,
		protocol.TaskStartRequest{Stdin: true, WaitS: 0.1,
			Command: cmd(`$l = [Console]::In.ReadLine(); 'got:' + $l`, `read line; echo "got:$line"`)})
	if started.Task.Status != protocol.StatusRunning {
		t.Fatalf("the reader was not waiting: %+v", started.Task)
	}
	id := started.Task.ID
	rpc[protocol.TaskWriteRequest, protocol.TaskWriteResult](t, conn, protocol.MethodTaskWrite,
		protocol.TaskWriteRequest{ID: id, Data: []byte("hello\r\n")})
	var res json.RawMessage
	if err := conn.Call(ctx, protocol.MethodTaskCloseInput, protocol.TaskCloseInputRequest{ID: id}, &res); err != nil {
		t.Fatalf("task.close_input: %v", err)
	}
	info := rpc[protocol.TaskGetRequest, protocol.TaskInfo](t, conn, protocol.MethodTaskGet, protocol.TaskGetRequest{ID: id, WaitS: 10})
	if info.Status != protocol.StatusFinished || info.Outcome != protocol.OutcomeSuccess {
		t.Fatalf("after the end of its input: %+v", info)
	}
	out := rpc[protocol.TaskOutputRequest, protocol.TaskOutputResult](t, conn, protocol.MethodTaskOutput,
		protocol.TaskOutputRequest{ID: id, Stream: protocol.StreamStdout})
	if !strings.Contains(string(out.Data), "got:hello") {
		t.Errorf("output = %q", out.Data)
	}
	// A task without stdin has nothing to close, and says so.
	noinput := rpc[protocol.TaskStartRequest, protocol.TaskStartResult](t, conn, protocol.MethodTaskStart,
		protocol.TaskStartRequest{Shell: cmdShell(), Command: "echo plain", WaitS: 10})
	err := conn.Call(ctx, protocol.MethodTaskCloseInput, protocol.TaskCloseInputRequest{ID: noinput.Task.ID}, &res)
	if got := codeOf(err); got != protocol.CodeInvalidParams {
		t.Errorf("closing the input of a task that has none: code %d, error %v", got, err)
	}
}

// readTerminal reads a terminal's output from its start until want is in
// it, without its escape sequences, and fails the test if it is not within
// the time. It returns the offset after what it read.
func readTerminal(t *testing.T, conn *protocol.Conn, id, want string, within time.Duration) int64 {
	t.Helper()
	deadline := time.Now().Add(within)
	var got []byte
	for !strings.Contains(plain(got), want) {
		if time.Now().After(deadline) {
			t.Fatalf("the terminal did not say %q within %v; it said %q", want, within, plain(got))
		}
		page := rpc[protocol.PtyReadRequest, protocol.TaskOutputResult](t, conn, protocol.MethodPtyRead,
			protocol.PtyReadRequest{ID: id, Offset: int64(len(got)), WaitS: 1})
		if page.Reset || len(page.Data) == 0 && page.EOF {
			t.Fatalf("the terminal ended before it said %q; it said %q", want, plain(got))
		}
		got = append(got, page.Data...)
	}
	return int64(len(got))
}

// readTerminalFor reads what a terminal says from an offset for a while,
// and returns it.
// readTerminalFor reads what a terminal says from an offset for a while.
// It returns what it read, and the offset after it.
func readTerminalFor(t *testing.T, conn *protocol.Conn, id string, from int64, for_ time.Duration) ([]byte, int64) {
	t.Helper()
	var got []byte
	deadline := time.Now().Add(for_)
	for time.Now().Before(deadline) {
		page := rpc[protocol.PtyReadRequest, protocol.TaskOutputResult](t, conn, protocol.MethodPtyRead,
			protocol.PtyReadRequest{ID: id, Offset: from + int64(len(got)), WaitS: 1})
		got = append(got, page.Data...)
		if page.EOF {
			break
		}
	}
	return got, from + int64(len(got))
}

// TestPtyMethodsAreTasks is the terminal in the protocol's own words: the
// pty methods are the task methods, and a terminal is a task.
func TestPtyMethodsAreTasks(t *testing.T) {
	a := startAgent(t, nil)
	conn, closeConn := dial(t, a, ssh.PublicKeys(enroll(t, a, "laptop")), "alice")
	defer closeConn()

	opened := rpc[protocol.PtyOpenRequest, protocol.TaskStartResult](t, conn, protocol.MethodPtyOpen,
		protocol.PtyOpenRequest{Command: "echo on-tty", Shell: cmdShell(), Cols: 100, Rows: 30})
	if !opened.Task.TTY || opened.Task.ID == "" {
		t.Fatalf("pty.open = %+v", opened.Task)
	}
	id := opened.Task.ID
	// It is found by the task methods, and it is on a terminal.
	info := rpc[protocol.TaskGetRequest, protocol.TaskInfo](t, conn, protocol.MethodTaskGet, protocol.TaskGetRequest{ID: id, WaitS: 20})
	if !info.TTY || info.Status != protocol.StatusFinished {
		t.Fatalf("what pty.open started: %+v", info)
	}
	var res json.RawMessage
	if got := codeOf(conn.Call(context.Background(), protocol.MethodTaskOutput, protocol.TaskOutputRequest{ID: id, Stream: protocol.StreamStdout}, &res)); got != protocol.CodeInvalidParams {
		t.Errorf("reading the stdout of a terminal: code %d, want %d", got, protocol.CodeInvalidParams)
	}
	page := rpc[protocol.PtyReadRequest, protocol.TaskOutputResult](t, conn, protocol.MethodPtyRead, protocol.PtyReadRequest{ID: id})
	if !strings.Contains(string(page.Data), "on-tty") || !page.EOF {
		t.Errorf("pty.read = %+v (%q)", page, page.Data)
	}
	if got := codeOf(conn.Call(context.Background(), protocol.MethodPtyResize, protocol.TaskResizeRequest{ID: id, Cols: 120, Rows: 40}, &res)); got != protocol.CodeInvalidParams {
		t.Errorf("resizing a finished terminal: code %d, want %d and an explanation", got, protocol.CodeInvalidParams)
	}
	closed := rpc[protocol.TaskKillRequest, protocol.TaskInfo](t, conn, protocol.MethodPtyClose, protocol.TaskKillRequest{ID: id})
	if closed.Status != protocol.StatusFinished {
		t.Errorf("pty.close = %+v", closed)
	}
}

// tickerCommand runs until it is interrupted, saying so four times a second.
func tickerCommand() string {
	return cmd(
		`powershell -NoProfile -Command "while($true){ Write-Output tick; Start-Sleep -Milliseconds 250 }"`,
		// One process, and not a loop of the shell's around sleep: an
		// interrupt that comes between two sleeps is lost on bash and dash
		// now and then, in a subshell too, and the loop goes on.
		`perl -e '$|=1; while(1){ print "tick\n"; select(undef,undef,undef,0.25) }'`)
}

// sizeCommand says the size of the terminal it runs on, as COLUMNSxROWS,
// a moment after it starts, so that a client has time to resize the
// terminal first. cmd.exe has no command of its own for it, so on Windows
// it asks the .NET console, which reads the size from the pseudoconsole.
func sizeCommand() string {
	return cmd(
		`powershell -NoProfile -Command "Start-Sleep -Seconds 3; [Console]::WindowWidth.ToString() + 'x' + [Console]::WindowHeight"`,
		`sleep 3; echo "size:$(stty size | awk '{print $2"x"$1}')"`)
}

// TestTerminalTaskIsInteractive is a task on a terminal that a client
// drives by hand, as the MCP terminal tools do: the terminal follows a
// resize, a command typed into the shell runs, and a Ctrl-C reaches what
// runs.
func TestTerminalTaskIsInteractive(t *testing.T) {
	if runtime.GOOS != "windows" {
		// As the command line does before it runs an agent. A process
		// started in the background of a script ignores the interrupt, and
		// so would all that it starts: catching it is what gives a program
		// on the terminal the default back.
		caught := make(chan os.Signal, 1)
		signal.Notify(caught, os.Interrupt)
		defer signal.Stop(caught)
	}
	a := startAgent(t, nil)
	conn, closeConn := dial(t, a, ssh.PublicKeys(enroll(t, a, "laptop")), "alice")
	defer closeConn()
	typeTerminal := func(id, s string) {
		rpc[protocol.TaskWriteRequest, protocol.TaskWriteResult](t, conn, protocol.MethodPtyWrite,
			protocol.TaskWriteRequest{ID: id, Data: []byte(s)})
	}

	// The terminal follows the client's idea of its size.
	sized := rpc[protocol.PtyOpenRequest, protocol.TaskStartResult](t, conn, protocol.MethodPtyOpen,
		protocol.PtyOpenRequest{Command: sizeCommand(), Shell: cmdShell(), Cols: 100, Rows: 30})
	var res json.RawMessage
	if err := conn.Call(context.Background(), protocol.MethodPtyResize, protocol.TaskResizeRequest{ID: sized.Task.ID, Cols: 137, Rows: 41}, &res); err != nil {
		t.Fatalf("pty.resize: %v", err)
	}
	readTerminal(t, conn, sized.Task.ID, "137x41", 30*time.Second)

	// The shell itself, waiting for input. (cmd.exe on Windows: an
	// interactive PowerShell loads the user's profile, and a profile can
	// leave something running that keeps the shell from ending.)
	opened := rpc[protocol.PtyOpenRequest, protocol.TaskStartResult](t, conn, protocol.MethodPtyOpen,
		protocol.PtyOpenRequest{Shell: cmdShell(), Cols: 100, Rows: 30})
	id := opened.Task.ID
	// A line typed on a terminal ends with a carriage return.
	typeTerminal(id, "echo typed-in\r")
	readTerminal(t, conn, id, "typed-in\r", 30*time.Second)
	typeTerminal(id, tickerCommand()+"\r")
	at := readTerminal(t, conn, id, "tick", 30*time.Second)

	// Let it get going, drain what it has said so far, then interrupt it
	// with the byte a terminal takes for Ctrl-C.
	time.Sleep(1500 * time.Millisecond)
	_, at = readTerminalFor(t, conn, id, at, 300*time.Millisecond)
	typeTerminal(id, "\x03")
	// The console takes a moment to act on the interrupt, and what the
	// program said until then is still on its way. That window is where
	// the interrupt lands, so it is not judged; the shell comes back in
	// it. The window after it holds only what came once it had.
	_, at = readTerminalFor(t, conn, id, at, 1500*time.Millisecond)
	after, _ := readTerminalFor(t, conn, id, at, 1200*time.Millisecond)
	if n := strings.Count(plain(after), "tick"); n > 0 {
		t.Errorf("the program kept running after Ctrl-C: %d more ticks (%q)", n, plain(after))
	}
	if info := rpc[protocol.TaskGetRequest, protocol.TaskInfo](t, conn, protocol.MethodTaskGet, protocol.TaskGetRequest{ID: id}); info.Status != protocol.StatusRunning {
		t.Fatalf("the shell ended on an interrupt; it was to stay: %+v", info)
	}
	killed := rpc[protocol.TaskKillRequest, protocol.TaskInfo](t, conn, protocol.MethodPtyClose, protocol.TaskKillRequest{ID: id})
	if killed.Status != protocol.StatusFinished || killed.Outcome != protocol.OutcomeKilled {
		t.Errorf("pty.close = %+v", killed)
	}
	// A terminal that is gone cannot be written to any more.
	if got := codeOf(conn.Call(context.Background(), protocol.MethodPtyWrite, protocol.TaskWriteRequest{ID: id, Data: []byte("x")}, &res)); got != protocol.CodeInvalidParams {
		t.Errorf("writing to a closed terminal: code %d, want %d", got, protocol.CodeInvalidParams)
	}
}

// plain is terminal output without its escape sequences.
func plain(b []byte) string { return string(client.StripANSI(b)) }
