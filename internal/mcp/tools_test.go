package mcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"tailpaw/internal/client"
	"tailpaw/internal/protocol"
	"tailpaw/internal/testutil"
)

// readerCommand reads lines from its stdin and writes them to its stdout as
// they come, until the input ends. On Windows that takes PowerShell: cmd's
// findstr holds everything back until its input ends.
func readerCommand() string {
	return command(`while (($line = [Console]::In.ReadLine()) -ne $null) { [Console]::Out.WriteLine($line); [Console]::Out.Flush() }`, "cat")
}

// readerShell is the shell readerCommand is written for.
func readerShell() string {
	return command("pwsh", "")
}

// TestTasks is a task from its start: fed by task_write, read as text and as
// the bytes, asked for its state, and ended.
func TestTasks(t *testing.T) {
	b := newBench(t, testutil.Options{})
	cs := run(t, b.server()).connect("")

	var started protocol.TaskStartResult
	ask(t, cs, "task_start", map[string]any{"command": readerCommand(), "shell": readerShell(), "stdin": true}).into(t, &started)
	if started.Task.ID == "" || started.Task.Status != protocol.StatusRunning || started.Output != nil {
		t.Fatalf("task_start = %+v", started)
	}
	id := started.Task.ID

	var wrote writtenData
	ask(t, cs, "task_write", map[string]any{"task_id": id, "data": "line-one\n"}).into(t, &wrote)
	if wrote.Written != len("line-one\n") {
		t.Errorf("task_write = %+v", wrote)
	}

	// What it echoed, as text.
	var out outputData
	ask(t, cs, "task_output", map[string]any{"task_id": id, "wait_s": 10}).into(t, &out)
	if out.TaskID != id || out.Start != 0 || out.Next == 0 || out.EOF || out.Reset || out.Encoding == "" || !strings.Contains(out.Data, "line-one") {
		t.Fatalf("task_output = %+v", out)
	}

	// And as the bytes themselves.
	var raw outputData
	ask(t, cs, "task_output", map[string]any{"task_id": id, "raw": true}).into(t, &raw)
	got, err := base64.StdEncoding.DecodeString(raw.DataBase64)
	if err != nil || !strings.Contains(string(got), "line-one") || raw.Data != "" || raw.Encoding != "" {
		t.Errorf("task_output raw = %+v (%q, %v)", raw, got, err)
	}

	// A stream nothing was written to answers at once, with nothing.
	var quiet outputData
	ask(t, cs, "task_output", map[string]any{"task_id": id, "stream": "stderr"}).into(t, &quiet)
	if quiet.Data != "" || quiet.EOF || quiet.Next != 0 {
		t.Errorf("the silent stream = %+v", quiet)
	}

	// Its state, without waiting.
	var state protocol.TaskInfo
	ask(t, cs, "task_status", map[string]any{"task_id": id}).into(t, &state)
	if state.ID != id || state.Status != protocol.StatusRunning || state.Outcome != "" || state.Command != readerCommand() {
		t.Errorf("task_status = %+v", state)
	}

	// Ended, with everything it started.
	var final protocol.TaskInfo
	ask(t, cs, "task_kill", map[string]any{"task_id": id}).into(t, &final)
	if final.Status != protocol.StatusFinished || final.Outcome != protocol.OutcomeKilled {
		t.Fatalf("task_kill = %+v", final)
	}

	// Asking a finished task to wait does not.
	began := time.Now()
	ask(t, cs, "task_status", map[string]any{"task_id": id, "wait_s": 30}).into(t, &state)
	if took := time.Since(began); took > 5*time.Second || state.Status != protocol.StatusFinished {
		t.Errorf("task_status with a wait took %v: %+v", took, state)
	}
	// Nor does writing to it.
	ask(t, cs, "task_write", map[string]any{"task_id": id, "data": "late\n"}).failure(t, client.ErrRemote)

	// A task started without a stdin has none to write to.
	var plain protocol.TaskStartResult
	ask(t, cs, "task_start", map[string]any{"command": slowCommand(), "shell": shell()}).into(t, &plain)
	ask(t, cs, "task_write", map[string]any{"task_id": plain.Task.ID, "data": "x"}).failure(t, client.ErrRemote)
	ask(t, cs, "task_kill", map[string]any{"task_id": plain.Task.ID}).into(t, &final)

	// The end of its input is what releases a reader, and close is how an
	// agent gives it: the reader finishes by itself, with success, instead
	// of waiting to be killed.
	var reader protocol.TaskStartResult
	ask(t, cs, "task_start", map[string]any{"command": readerCommand(), "shell": readerShell(), "stdin": true}).into(t, &reader)
	wrote = writtenData{}
	ask(t, cs, "task_write", map[string]any{"task_id": reader.Task.ID, "data": "line-two\n", "close": true}).into(t, &wrote)
	if wrote.Written != len("line-two\n") || !wrote.Closed {
		t.Errorf("task_write with close = %+v", wrote)
	}
	ask(t, cs, "task_status", map[string]any{"task_id": reader.Task.ID, "wait_s": 10}).into(t, &state)
	if state.Status != protocol.StatusFinished || state.Outcome != protocol.OutcomeSuccess {
		t.Fatalf("the reader after the close = %+v", state)
	}
	ask(t, cs, "task_output", map[string]any{"task_id": reader.Task.ID}).into(t, &out)
	if !strings.Contains(out.Data, "line-two") || !out.EOF {
		t.Errorf("what the reader wrote before the end of its input = %+v", out)
	}
	// Closing again is nothing wrong: the input is at its end, which is
	// all that close asks for. Writing still is refused.
	wrote = writtenData{}
	ask(t, cs, "task_write", map[string]any{"task_id": reader.Task.ID, "close": true}).into(t, &wrote)
	if !wrote.Closed || wrote.Written != 0 {
		t.Errorf("closing again = %+v", wrote)
	}
	ask(t, cs, "task_write", map[string]any{"task_id": reader.Task.ID, "data": "late\n"}).failure(t, client.ErrRemote)

	// A reader that ends on its first line, without waiting for the end
	// of its input, is fed and closed in one call. The line is written,
	// the task ends on it, and the close that follows it finds nothing
	// wrong. It was an error, which read as the write having failed.
	var first protocol.TaskStartResult
	ask(t, cs, "task_start", map[string]any{
		"command": command(`$line = [Console]::In.ReadLine(); [Console]::Out.WriteLine($line)`, "head -1"),
		"shell":   readerShell(), "stdin": true,
	}).into(t, &first)
	wrote = writtenData{}
	ask(t, cs, "task_write", map[string]any{"task_id": first.Task.ID, "data": "only-line\n", "close": true}).into(t, &wrote)
	if wrote.Written != len("only-line\n") || !wrote.Closed {
		t.Errorf("task_write with close on a first-line reader = %+v", wrote)
	}
	ask(t, cs, "task_status", map[string]any{"task_id": first.Task.ID, "wait_s": 10}).into(t, &state)
	if state.Status != protocol.StatusFinished || state.Outcome != protocol.OutcomeSuccess {
		t.Fatalf("the first-line reader = %+v", state)
	}
	ask(t, cs, "task_output", map[string]any{"task_id": first.Task.ID}).into(t, &out)
	if !strings.Contains(out.Data, "only-line") || !out.EOF {
		t.Errorf("what the first-line reader wrote = %+v", out)
	}

	// All four are listed, the newest first.
	var tasks []protocol.TaskInfo
	ask(t, cs, "task_list", nil).into(t, &tasks)
	if len(tasks) != 4 || tasks[0].ID != first.Task.ID || tasks[1].ID != reader.Task.ID || tasks[2].ID != plain.Task.ID || tasks[3].ID != id {
		t.Errorf("task_list = %+v", tasks)
	}
}

// TestFiles is a file on a device: written, read, described, listed, and
// moved both ways.
func TestFiles(t *testing.T) {
	b := newBench(t, testutil.Options{})
	cs := run(t, b.server()).connect("")
	dir := filepath.Join(b.device.DataDir, "mcp-files")
	path := filepath.Join(dir, "hello.txt")
	text := "héllo tailpaw\nsecond line\n"

	var wrote writeFileData
	ask(t, cs, "write_file", map[string]any{"path": path, "data": text}).into(t, &wrote)
	if wrote.Path != path || wrote.Bytes != len(text) || wrote.SHA256 != digest(text) {
		t.Fatalf("write_file = %+v", wrote)
	}

	var read readFileData
	ask(t, cs, "read_file", map[string]any{"path": path}).into(t, &read)
	if read.Path != path || read.Data != text || read.Encoding != "utf-8" || read.Truncated || read.Binary ||
		read.SHA256 != wrote.SHA256 || read.Bytes != len(text) {
		t.Fatalf("read_file = %+v", read)
	}

	var stat fileStat
	ask(t, cs, "stat", map[string]any{"path": path}).into(t, &stat)
	if stat.Name != "hello.txt" || stat.IsDir || stat.Size != int64(len(text)) || !strings.Contains(stat.Mode, "rw") || stat.ModTime.IsZero() {
		t.Errorf("stat = %+v", stat)
	}

	var ls listDirData
	ask(t, cs, "list_dir", map[string]any{"path": dir}).into(t, &ls)
	if ls.Path != dir || len(ls.Entries) != 1 || ls.Entries[0] != stat {
		t.Errorf("list_dir = %+v, want the one file %v", ls, stat)
	}

	// Bytes that are not text go in as base64 and come out as such.
	blob := filepath.Join(dir, "blob.bin")
	rawBytes := []byte{0, 1, 2, 255, 254, '\n', 0}
	ask(t, cs, "write_file", map[string]any{"path": blob, "data_base64": base64.StdEncoding.EncodeToString(rawBytes), "mode": "600"}).into(t, &wrote)
	if wrote.Bytes != len(rawBytes) || wrote.SHA256 != digest(string(rawBytes)) {
		t.Errorf("write_file with data_base64 = %+v", wrote)
	}
	ask(t, cs, "read_file", map[string]any{"path": blob}).into(t, &read)
	if !read.Binary || read.Data != "" || read.DataBase64 != "" || read.Bytes != len(rawBytes) {
		t.Errorf("read_file of a binary file = %+v", read)
	}
	ask(t, cs, "read_file", map[string]any{"path": blob, "raw": true}).into(t, &read)
	if read.DataBase64 != base64.StdEncoding.EncodeToString(rawBytes) || read.Data != "" {
		t.Errorf("read_file raw = %+v", read)
	}

	// A whole file goes with upload, and comes back with download. The
	// device is on this machine, so the test can check what landed.
	local := filepath.Join(t.TempDir(), "local.bin")
	data := make([]byte, 200<<10)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(local, data, 0o600); err != nil {
		t.Fatal(err)
	}
	remote := filepath.Join(dir, "uploaded.bin")
	var up, down client.TransferResult
	ask(t, cs, "upload", map[string]any{"local": local, "remote": remote}).into(t, &up)
	if up.Bytes != int64(len(data)) || up.SHA256 != digest(string(data)) || !strings.HasSuffix(filepath.ToSlash(up.Path), "mcp-files/uploaded.bin") {
		t.Errorf("upload = %+v", up)
	}
	if landed, err := os.ReadFile(remote); err != nil || digest(string(landed)) != up.SHA256 {
		t.Errorf("what the device received: %v", err)
	}
	// Without overwrite, a file that is there stays as it is.
	ask(t, cs, "upload", map[string]any{"local": local, "remote": remote}).failure(t, client.ErrFile)
	ask(t, cs, "upload", map[string]any{"local": local, "remote": remote, "overwrite": true}).into(t, &up)

	copyPath := filepath.Join(t.TempDir(), "copy.bin")
	ask(t, cs, "download", map[string]any{"remote": remote, "local": copyPath}).into(t, &down)
	if down.Bytes != up.Bytes || down.SHA256 != up.SHA256 || down.Path != copyPath {
		t.Errorf("download = %+v", down)
	}
	if back, err := os.ReadFile(copyPath); err != nil || digest(string(back)) != up.SHA256 {
		t.Errorf("what was downloaded: %v", err)
	}

	// read_file stops at its limit and says so.
	ask(t, cs, "read_file", map[string]any{"path": remote, "raw": true, "max_bytes": 1000}).into(t, &read)
	if !read.Truncated || read.Bytes != 1000 || len(read.DataBase64) != base64.StdEncoding.EncodedLen(1000) {
		t.Errorf("read_file past its limit = %+v", read)
	}
	// Its default limit is 1 MiB.
	big := make([]byte, defaultReadFile+16)
	for i := range big {
		big[i] = byte('a' + i%26)
	}
	long := filepath.Join(dir, "long.txt")
	ask(t, cs, "upload", map[string]any{"local": writeTemp(t, big), "remote": long}).into(t, &up)
	ask(t, cs, "read_file", map[string]any{"path": long}).into(t, &read)
	if !read.Truncated || read.Bytes != defaultReadFile || read.SHA256 != digest(string(big[:defaultReadFile])) {
		t.Errorf("read_file of a long file = %+v", read)
	}

	// What is not there.
	missing := filepath.Join(dir, "nope.txt")
	e := ask(t, cs, "read_file", map[string]any{"path": missing}).failure(t, client.ErrFile)
	if !strings.Contains(e.Message, "no such file") {
		t.Errorf("a missing file = %+v", e)
	}
	ask(t, cs, "stat", map[string]any{"path": missing}).failure(t, client.ErrFile)
	ask(t, cs, "download", map[string]any{"remote": missing, "local": filepath.Join(t.TempDir(), "x")}).failure(t, client.ErrFile)
	ask(t, cs, "upload", map[string]any{"local": missing, "remote": "x"}).failure(t, client.ErrFile)
}

// TestForward is a port on the device's loopback listening on this computer,
// used, and closed. The agent runs on this machine, so its loopback is the
// test's: the echo server stands for a service on the device.
func TestForward(t *testing.T) {
	b := newBench(t, testutil.Options{})
	srv := b.server()
	s := run(t, srv)
	cs := s.connect("")
	echoPort := echoServer(t)
	echo := strconv.Itoa(echoPort)
	live := func() int {
		st := state(t, srv)
		st.mu.Lock()
		defer st.mu.Unlock()
		return len(st.forwards)
	}

	// Without a local port, a free one is picked.
	var fw forwardData
	ask(t, cs, "forward", map[string]any{"forwards": []string{echo}}).into(t, &fw)
	if len(fw.Forwards) != 1 {
		t.Fatalf("forward = %+v", fw)
	}
	one := fw.Forwards[0]
	if one.RemotePort != echoPort || one.LocalPort != port(one.LocalAddr) || one.Device != "bench-01" ||
		!strings.HasPrefix(one.LocalAddr, "127.0.0.1:") || one.LocalPort == 0 {
		t.Fatalf("the forward = %+v", one)
	}
	if got := exchange(t, one.LocalAddr, "ping\n"); got != "ping\n" {
		t.Errorf("through the forward came back %q", got)
	}

	// Two at once, one of which cannot listen on a port that is taken:
	// neither is made, and the forward there already is stays.
	ask(t, cs, "forward", map[string]any{"forwards": []string{echo, fmt.Sprintf("%d:%d", one.LocalPort, echoPort)}}).failure(t, client.ErrRemote)
	if live() != 1 || exchange(t, one.LocalAddr, "still\n") != "still\n" {
		t.Errorf("a failed forward left %d forwards, or broke the old one", live())
	}

	// Two more, closed one by its address and the rest by the device.
	var two forwardData
	ask(t, cs, "forward", map[string]any{"forwards": []string{echo, echo}}).into(t, &two)
	if len(two.Forwards) != 2 || two.Forwards[0].LocalAddr == two.Forwards[1].LocalAddr || live() != 3 {
		t.Fatalf("forward = %+v", two)
	}
	var closed unforwardData
	ask(t, cs, "unforward", map[string]any{"local_addr": two.Forwards[0].LocalAddr}).into(t, &closed)
	if len(closed.Closed) != 1 || closed.Closed[0].LocalAddr != two.Forwards[0].LocalAddr {
		t.Errorf("unforward = %+v", closed)
	}
	if isListening(two.Forwards[0].LocalAddr) {
		t.Error("the closed forward still listens")
	}
	ask(t, cs, "unforward", map[string]any{"local_addr": two.Forwards[0].LocalAddr}).failure(t, client.ErrInvalid)
	ask(t, cs, "unforward", nil).into(t, &closed)
	if len(closed.Closed) != 2 || live() != 0 {
		t.Errorf("unforward of the rest = %+v, with %d left", closed, live())
	}
	for _, f := range append(two.Forwards[1:], one) {
		if isListening(f.LocalAddr) {
			t.Errorf("%s still listens", f.LocalAddr)
		}
	}

	// A forward belongs to a connection: when that ends, the forward goes
	// with it, and its port is free again.
	ask(t, cs, "forward", map[string]any{"forwards": []string{fmt.Sprintf("%d:%d", one.LocalPort, echoPort)}}).into(t, &fw)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sess, err := state(t, srv).pool.Session(ctx, "bench-01")
	if err != nil {
		t.Fatal(err)
	}
	sess.Close()
	deadline := time.Now().Add(10 * time.Second)
	for live() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if live() != 0 || isListening(one.LocalAddr) {
		t.Errorf("a forward outlived its connection: %d left", live())
	}
	// The next call connects again, and the port can be used once more.
	ask(t, cs, "forward", map[string]any{"forwards": []string{fmt.Sprintf("%d:%d", one.LocalPort, echoPort)}}).into(t, &fw)
	if got := exchange(t, fw.Forwards[0].LocalAddr, "again\n"); got != "again\n" {
		t.Errorf("through the new forward came back %q", got)
	}
}

// echoServer is a listener on the loopback interface that answers every
// connection with what it is sent. It returns its port, and stops when the
// test ends.
func echoServer(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn) //nolint:errcheck // until the other end is done
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// exchange sends text to a listening address and returns what came back.
func exchange(t *testing.T, addr, text string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("connecting to %s: %v", addr, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck // a pipe always takes a deadline
	if _, err := io.WriteString(conn, text); err != nil {
		t.Fatalf("writing to %s: %v", addr, err)
	}
	got := make([]byte, len(text))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("reading from %s: %v", addr, err)
	}
	return string(got)
}

// isListening reports whether something accepts connections at addr.
func isListening(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// port is the port of an "address:port".
func port(addr string) int {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return -1
	}
	n, _ := strconv.Atoi(p)
	return n
}

// digest is the SHA-256 of b, as the tools tell it.
func digest(b string) string {
	sum := sha256.Sum256([]byte(b))
	return hex.EncodeToString(sum[:])
}

// writeTemp writes data to a file of its own and returns the path.
func writeTemp(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
