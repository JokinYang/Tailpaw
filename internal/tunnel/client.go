package tunnel

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/types/logger"
)

// drainBudget is how long a client waits for its last packets to be sent
// before it is closed. The tunnel's TCP stack lives in this process: a
// one-shot command that exits right after closing a connection can lose
// the final acknowledgement, which leaves the device retransmitting to a
// peer that is gone.
const drainBudget = 200 * time.Millisecond

// ClientOptions configure a Client.
type ClientOptions struct {
	// DERPMapURL fetches the relay map from elsewhere than tailcat's own
	// server. It only matters for an address that names a relay region by
	// its number; every address Tailpaw builds embeds the whole region.
	DERPMapURL string
	Logf       logger.Logf
}

// Client is a local node that reaches one device through a relay. Dial
// through it; Close when done.
//
// Every Client is a new node with a key of its own. That is a rule, not
// a default: a device keeps one path per client node key, so two clients
// sharing a key never complete a handshake, and a key reused after its
// client closed stalls for seconds. Which is also why a local tool keeps
// no node key on disk, and why devices do not admit clients by node key:
// the pre-shared key inside every tunnel is what admits them.
type Client struct {
	tc   *tailcat.Client
	once sync.Once
}

// NewClient prepares a client for the device that server, a tailcat
// address, names. The address is checked now; nothing is started until
// Dial.
func NewClient(server string, opts ClientOptions) (*Client, error) {
	if _, err := tailcat.ParseAddr(tailcat.Addr(server)); err != nil {
		return nil, fmt.Errorf("tunnel: device address: %w", err)
	}
	logf := opts.Logf
	if logf == nil {
		logf = logger.Discard
	}
	return &Client{tc: &tailcat.Client{Server: tailcat.Addr(server), DERPMapURL: opts.DERPMapURL, Logf: logf}}, nil
}

// Dial opens a TCP connection to port on the device through the tunnel.
// The first call starts the tunnel: it registers with the relay, learns
// the device through it and completes the WireGuard handshake, all within
// ctx. A call that fails can be retried; so can one that ran out of ctx,
// with a ctx that allows more time.
//
// Give it a budget of seconds, not less than six: a handshake packet lost
// under load is only retransmitted after five. For the same reason a Dial
// that ends with ctx is not proof that the device is unreachable.
func (c *Client) Dial(ctx context.Context, port int) (net.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("tunnel: port %d", port)
	}
	conn, err := c.tc.DialTCPPort(ctx, uint16(port))
	if err != nil {
		return nil, fmt.Errorf("tunnel: %w", err)
	}
	return conn, nil
}

// Ping measures the round trip to the device through the relay, starting
// the tunnel if it is not up. It proves that the device registered with
// the relay and answered; a wrong pre-shared key is not caught by it, as
// that only shows in the handshake Dial performs.
func (c *Client) Ping(ctx context.Context) (time.Duration, error) {
	res, err := c.tc.Ping(ctx)
	if err != nil {
		return 0, fmt.Errorf("tunnel: %w", err)
	}
	return res.Latency, nil
}

// Close closes the tunnel after what it still had to send is sent, or
// after a short wait. It is for a client whose connections were used; one
// that is being abandoned, a loser of a race or a failed attempt, is
// closed by Abandon. It is safe to call both, and more than once.
func (c *Client) Close() error {
	c.once.Do(func() {
		if c.tc == nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), drainBudget)
		c.tc.DrainTCP(ctx) //nolint:errcheck // the wait is all that is asked of it
		cancel()
		c.tc.Close() //nolint:errcheck // nothing is left to tell
	})
	return nil
}

// Abandon closes the tunnel at once, dropping whatever was still to be
// sent. See Close for when that is right.
func (c *Client) Abandon() {
	c.once.Do(func() {
		if c.tc != nil {
			c.tc.Close() //nolint:errcheck // nothing is left to tell
		}
	})
}
