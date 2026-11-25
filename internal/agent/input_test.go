package agent

import (
	"encoding/json"
	"testing"

	"golang.org/x/crypto/ssh"

	"tailpaw/internal/protocol"
)

// TestClosingTheInputOfAFinishedTask is task.close_input on a task that
// has ended. A client that writes a last line and closes in two calls
// cannot make them one, and a task often enough ends in between; that was
// an error, which read as the write having failed.
func TestClosingTheInputOfAFinishedTask(t *testing.T) {
	a := startAgent(t, nil)
	conn, closeConn := dial(t, a, ssh.PublicKeys(enroll(t, a, "laptop")), "alice")
	defer closeConn()
	started := rpc[protocol.TaskStartRequest, protocol.TaskStartResult](t, conn, protocol.MethodTaskStart,
		protocol.TaskStartRequest{Command: "echo done", Stdin: true, WaitS: 20})
	if started.Task.Status != protocol.StatusFinished {
		t.Fatalf("the task did not finish: %+v", started.Task)
	}

	// Closing it is nothing wrong, however often.
	for range 2 {
		rpc[protocol.TaskCloseInputRequest, json.RawMessage](t, conn, protocol.MethodTaskCloseInput,
			protocol.TaskCloseInputRequest{ID: started.Task.ID})
	}
	// Its stdin is still not one to write to.
	if got := code(t, conn, protocol.MethodTaskWrite, protocol.TaskWriteRequest{ID: started.Task.ID, Data: []byte("late\n")}); got != protocol.CodeInvalidParams {
		t.Errorf("writing to a task that finished = code %d, want %d", got, protocol.CodeInvalidParams)
	}
}
