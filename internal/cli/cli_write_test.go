package cli

import (
	"runtime"
	"strings"
	"testing"

	"tailpaw/internal/client"
	"tailpaw/internal/protocol"
)

// TestWriteToTask is a task's stdin, driven from another command line: a
// task started with --stdin reads what `tailpaw write` sends, and
// `tailpaw write --close` gives it the end of its input.
func TestWriteToTask(t *testing.T) {
	device := lanDevice(t)
	h := newHarness(t, device)
	h.pairLAN(device)

	// A program that reads its stdin to the end and says how many lines
	// there were, in each platform's default shell. (Not cmd's `find`: in
	// a shell that inherited Git's PATH it is GNU find, which would take
	// the arguments for directories.)
	counter := cmdLine{}
	if runtime.GOOS == "windows" {
		counter.text = "@($input).Count"
	} else {
		counter.text = "wc -l"
	}
	started := h.json(append(append([]string{"start", "--stdin"}, counter.flags...), "bench-01", "--", counter.text)...)
	var res protocol.TaskStartResult
	started.into(t, &res)
	if res.Task.ID == "" || res.Task.Status != protocol.StatusRunning {
		t.Fatalf("start = %+v", res)
	}
	id := res.Task.ID
	// It is waiting: nothing closes its input but this tool.
	if tasks := h.json("tasks", "bench-01"); !strings.Contains(tasks.out, `"status": "running"`) {
		t.Errorf("the reader is not waiting: %s", tasks.out)
	}

	h.input = "one\ntwo\n"
	if r := h.run("write", "bench-01", id); r.exit != 0 || !strings.Contains(r.out, "8 bytes written") {
		t.Errorf("write: exit %d, stdout %q, stderr %q", r.exit, r.out, r.errOut)
	}
	var written struct {
		Written int  `json:"written"`
		Closed  bool `json:"closed"`
	}
	h.input = "three\n"
	h.json("write", "bench-01", id).into(t, &written)
	if written.Written != 6 || written.Closed {
		t.Errorf("write --json = %+v", written)
	}
	// Still waiting, since the input is not closed.
	var closed struct {
		Closed bool `json:"closed"`
	}
	h.json("write", "--close", "bench-01", id).into(t, &closed)
	if !closed.Closed {
		t.Errorf("write --close = %+v", closed)
	}
	// The end of the input releases it, and it said what it counted.
	if r := h.run("output", "bench-01", id, "--follow"); r.exit != 0 || !strings.Contains(lines(r.out), "3") {
		t.Errorf("output --follow: exit %d, stdout %q, stderr %q", r.exit, r.out, r.errOut)
	}
	var ended struct {
		Status  string `json:"status"`
		Outcome string `json:"outcome"`
	}
	h.json("kill", "bench-01", id).into(t, &ended)
	if ended.Status != "finished" || ended.Outcome != "success" {
		t.Errorf("the reader ended as %+v", ended)
	}
	// A task without --stdin takes no input, and says so.
	quick := h.json(forCmd("echo plain", "echo plain").exec()...)
	var plain client.ExecResult
	quick.into(t, &plain)
	e := h.json("write", "bench-01", plain.TaskID, "--close").fails(t, client.ErrRemote)
	if !strings.Contains(e.Message, "stdin") {
		t.Errorf("closing the input of a task that has none = %+v", e)
	}
}
