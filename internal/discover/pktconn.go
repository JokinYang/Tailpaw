package discover

import (
	"net"
	"net/netip"
)

// dstConn is the responder's socket: it reads probes, says where each was
// sent to, and sends the replies. Each platform has its own.
//
// Where the platform cannot say where a datagram was sent to, reads report
// an invalid address and ModeHidden falls back to answering everything.

// control runs fn on the socket's descriptor.
func control(c *net.UDPConn, fn func(fd uintptr) error) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	err = rc.Control(func(fd uintptr) { ferr = fn(fd) })
	if err != nil {
		return err
	}
	return ferr
}

// udpAddr converts ap for the net package.
func udpAddr(ap netip.AddrPort) *net.UDPAddr {
	return &net.UDPAddr{IP: net.IP(ap.Addr().AsSlice()), Port: int(ap.Port())}
}
