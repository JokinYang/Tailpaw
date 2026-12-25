package client

import (
	"context"
	"errors"
	"sync"
	"time"

	"tailpaw/internal/protocol"
)

// keepaliveEvery is how often a pooled session says something to its
// device, to notice a connection that went dead and to keep a NAT's
// mapping for it alive.
const keepaliveEvery = 30 * time.Second

// errPoolClosed is what a pool answers once it is closed.
var errPoolClosed = fail(ErrCanceled, "the pool is closed")

// Pool keeps one session to each device open, for a process that lives
// long: an MCP server, which would otherwise build a tunnel again for
// every tool call. Sessions are connected on first use and replaced when
// they end.
//
// A pooled session is shared by every caller, which is what the session
// layer is made for: requests on one connection are matched by their ids.
type Pool struct {
	c   *Client
	opt ConnectOptions

	mu       sync.Mutex
	sessions map[string]*poolEntry
	closing  bool
	// closed is closed by Close; it ends the per-session watchers.
	closed chan struct{}
	once   sync.Once
	wg     sync.WaitGroup
}

// poolEntry is a device's session, or the attempt to get one that is
// under way. ready is closed once s and err are set.
type poolEntry struct {
	ready chan struct{}
	s     *Session
	err   error
}

// Pool returns a pool of sessions this client opens with opt.
func (c *Client) Pool(opt ConnectOptions) *Pool {
	return &Pool{c: c, opt: opt, sessions: map[string]*poolEntry{}, closed: make(chan struct{})}
}

// Session returns a live session to the device, connecting it first if
// there is none. A connection that is under way is waited for rather than
// duplicated, and its failure is every waiter's.
func (p *Pool) Session(ctx context.Context, name string) (*Session, error) {
	for {
		p.mu.Lock()
		if p.closing {
			p.mu.Unlock()
			return nil, errPoolClosed
		}
		e := p.sessions[name]
		if e == nil {
			e = &poolEntry{ready: make(chan struct{})}
			p.sessions[name] = e
			p.mu.Unlock()

			s, err := p.c.Connect(ctx, name, p.opt)
			p.mu.Lock()
			e.s, e.err = s, err
			if err != nil {
				delete(p.sessions, name)
			}
			close(e.ready)
			if err == nil && !p.closing {
				p.watch(s) // adds to the wait group under the lock
			}
			p.mu.Unlock()
			if err != nil {
				return nil, err
			}
			if p.closing {
				s.Close()
				return nil, errPoolClosed
			}
			return s, nil
		}
		p.mu.Unlock()

		select {
		case <-e.ready:
		case <-ctx.Done():
			return nil, AsError(ctx.Err())
		case <-p.closed:
			return nil, errPoolClosed
		}
		if e.err != nil {
			return nil, e.err
		}
		if e.s.Alive() {
			return e.s, nil
		}
		// It ended since: drop it and go around, where one caller
		// connects again and the others wait for it.
		p.mu.Lock()
		if p.sessions[name] == e {
			delete(p.sessions, name)
		}
		p.mu.Unlock()
	}
}

// Do runs fn on a live session to the device, connecting one if need be.
// fn is run once: a call that fails because the connection ended under it
// is reported as such, and says that another try is worth it, because
// whether the device did the work is not known.
func (p *Pool) Do(ctx context.Context, name string, fn func(*Session) error) error {
	s, err := p.Session(ctx, name)
	if err != nil {
		return err
	}
	err = fn(s)
	// The call may learn that the connection ended before the session does.
	cut := errors.Is(err, protocol.ErrClosed)
	if err != nil && (cut || !s.Alive()) {
		p.drop(s)
		if cut {
			// Nothing can be asked on it anymore, whatever is left of the
			// connection. Nobody is kept waiting for the rest to close.
			s.end()
			go s.Close()
		}
		if e := AsError(err); cut || e.Code == ErrRemote {
			ended := failWith(err, ErrUnreachable, "the connection to the device ended during the call")
			ended.Detail, ended.Retryable = e.Detail, true
			ended.Hint = "it is not known whether the device did the work; check before asking again for something that must not be done twice"
			return ended
		}
	}
	return err
}

// drop forgets a session, so that the next call connects again.
func (p *Pool) drop(s *Session) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for name, e := range p.sessions {
		if e.s == s {
			delete(p.sessions, name)
		}
	}
}

// watch keeps an eye on a pooled session until it ends or the pool does.
// p.mu is held, and the session is in the pool.
func (p *Pool) watch(s *Session) {
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		defer p.drop(s)
		ticker := time.NewTicker(keepaliveEvery)
		defer ticker.Stop()
		for {
			select {
			case <-p.closed:
				return
			case <-s.Done():
				return
			case <-ticker.C:
				// A global request that wants an answer. One that is not
				// answered in time means nobody is there; the session is
				// closed rather than left for a later call to hang on.
				answered := make(chan struct{})
				go func() {
					s.ssh.SendRequest("keepalive@openssh.com", true, nil) //nolint:errcheck // the answer is what matters
					close(answered)
				}()
				select {
				case <-answered:
				case <-time.After(keepaliveEvery):
					s.Close()
					return
				case <-s.Done():
					return
				case <-p.closed:
					return
				}
			}
		}
	}()
}

// Close ends every pooled session. The pool cannot be used afterwards.
func (p *Pool) Close() {
	p.once.Do(func() {
		p.mu.Lock()
		p.closing = true
		sessions := p.sessions
		p.sessions = map[string]*poolEntry{}
		p.mu.Unlock()
		close(p.closed)

		for _, e := range sessions {
			<-e.ready // a connection under way is closed once it is made
		}
		for _, e := range sessions {
			if e.s != nil {
				e.s.Close()
			}
		}
		p.wg.Wait()
	})
}
