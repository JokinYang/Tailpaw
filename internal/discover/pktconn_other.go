//go:build !windows && !aix && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !solaris && !zos

package discover

import (
	"errors"
	"net"
	"net/netip"
	"time"
)

// dstConn is pktConn where nothing says which address a datagram was sent
// to. Reads leave the destination invalid, so ModeHidden answers everything
// here, and broadcast is not available.
type dstConn struct{ udp *net.UDPConn }

func newDstConn(c *net.UDPConn) *dstConn { return &dstConn{udp: c} }

func (d *dstConn) knowsDst() bool { return false }

func (d *dstConn) readFrom(b []byte) (n int, src *net.UDPAddr, dst netip.Addr, err error) {
	n, src, err = d.udp.ReadFromUDP(b)
	return
}

func (d *dstConn) writeTo(b []byte, addr net.Addr) (int, error) { return d.udp.WriteTo(b, addr) }

func (d *dstConn) close() error { return d.udp.Close() }

func (d *dstConn) localAddr() net.Addr { return d.udp.LocalAddr() }

func (d *dstConn) setReadDeadline(t time.Time) error { return d.udp.SetReadDeadline(t) }

func setBroadcast(*net.UDPConn) error {
	return errors.New("discover: broadcast is not supported on this platform")
}
