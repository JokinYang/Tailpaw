package agent

import (
	"context"
	"net"
	"testing"
	"time"
)

// TestServingIsSaidOnce: Config.Serving is the sign that the agent is up,
// which a Windows service gives its manager before it lets itself be listed
// as running. A serving agent gives it, and once.
func TestServingIsSaidOnce(t *testing.T) {
	served := make(chan struct{}, 4)
	a := startAgent(t, func(c *Config) {
		c.Serving = func() { served <- struct{}{} }
	})
	select {
	case <-served:
	case <-time.After(10 * time.Second):
		t.Fatal("the agent is up and never said so")
	}
	if a.Addr() == nil {
		t.Error("it said so before its listener was up")
	}
	select {
	case <-served:
		t.Error("said it a second time")
	case <-time.After(300 * time.Millisecond):
	}
}

// TestAnAgentThatCannotStartNeverSaysItServes: the sign is not given while
// a listener is still to come up, or the service would be listed as running
// for the moment before the agent dies.
func TestAnAgentThatCannotStartNeverSaysItServes(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close() //nolint:errcheck // done with it
	said := false       // written on Run's goroutine, read once Run has returned
	cfg := Config{
		DataDir: t.TempDir(), Name: "bench-01", Version: "0.1.0-test",
		SSHBind: taken.Addr().String(), SSHPort: 0, DiscoverPort: -1,
		Serving: func() { said = true },
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := a.Run(context.Background()); err == nil {
		t.Fatal("an agent whose address is taken came up all the same")
	}
	if said {
		t.Error("an agent that could not start said it serves")
	}
}
