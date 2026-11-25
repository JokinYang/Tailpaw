package sshserver

import (
	"time"

	gliderssh "github.com/tailscale/gliderssh"
)

// gonePoll is how often a session asks whether its client is still there.
const gonePoll = time.Second

// goneProbe is the channel request a session sends to ask that. Clients
// answer a request they do not know with a failure, which is all that is
// looked for; nothing acts on it.
const goneProbe = "tailpaw-still-there"

// sessionGone returns a channel that is closed once the client has closed
// the session, whether by closing the connection or only this session's
// channel.
//
// The connection's context says only the first, and a client may well do
// the second: a multiplexing one runs each command on a channel of a
// connection it keeps, and a client that gives up on a command closes the
// channel. Its end of the channel's input is no sign either: that is only
// EOF on the command's stdin, which `ssh host cmd < file` sends while
// waiting for the output.
//
// What does say is that nothing answers on a closed channel any more: a
// request that wants a reply comes back with EOF instead of an answer. So
// that is asked, now and then, for as long as the session runs. Without
// it a command would outlive the session that asked for it, holding one
// of the few slots there are, until it happened to exit.
func sessionGone(sess gliderssh.Session) <-chan struct{} {
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		ticker := time.NewTicker(gonePoll)
		defer ticker.Stop()
		for {
			select {
			case <-sess.Context().Done():
				return
			case <-ticker.C:
			}
			// This waits for the answer for as long as the client takes,
			// and returns at once once the channel is closed.
			if _, err := sess.SendRequest(goneProbe, true, nil); err != nil {
				return
			}
		}
	}()
	return gone
}
