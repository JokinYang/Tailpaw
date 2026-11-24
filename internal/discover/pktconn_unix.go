//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris || zos

package discover

import (
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
)

// dstConn is pktConn where the IP layer passes the destination of each
// datagram along as a control message (IP_PKTINFO on Linux, IP_RECVDSTADDR
// on the BSDs), which golang.org/x/net/ipv4 parses.
type dstConn struct {
	p     *ipv4.PacketConn
	known bool
}

func newDstConn(c *net.UDPConn) *dstConn {
	p := ipv4.NewPacketConn(c)
	return &dstConn{p: p, known: p.SetControlMessage(ipv4.FlagDst, true) == nil}
}

func (d *dstConn) knowsDst() bool { return d.known }

func (d *dstConn) readFrom(b []byte) (n int, src *net.UDPAddr, dst netip.Addr, err error) {
	n, cm, addr, err := d.p.ReadFrom(b)
	src, _ = addr.(*net.UDPAddr)
	if cm != nil {
		if a, ok := netip.AddrFromSlice(cm.Dst); ok {
			dst = a.Unmap()
		}
	}
	return
}

func (d *dstConn) writeTo(b []byte, addr net.Addr) (int, error) { return d.p.WriteTo(b, nil, addr) }

func (d *dstConn) close() error { return d.p.Close() }

func (d *dstConn) localAddr() net.Addr { return d.p.LocalAddr() }

func (d *dstConn) setReadDeadline(t time.Time) error { return d.p.SetReadDeadline(t) }

// setBroadcast lets the socket send to broadcast addresses.
func setBroadcast(c *net.UDPConn) error {
	return control(c, func(fd uintptr) error {
		return syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
	})
}
