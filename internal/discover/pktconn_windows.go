//go:build windows

package discover

import (
	"net"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// dstConn is pktConn on Windows. It reports where each datagram was sent to,
// which is how ModeHidden tells a probe to the agent's own address from a
// broadcast.
//
// golang.org/x/net/ipv4 is no help here: its SetControlMessage is a stub that
// answers "not implemented". The socket option works all the same (IP_PKTINFO
// on UDP sockets arrived in Windows 10 1703; measured on Windows 11), and
// net.UDPConn.ReadMsgUDP hands out the control message. It leaves the parsing
// to the caller.
type dstConn struct {
	udp   *net.UDPConn
	oob   []byte
	known bool // IP_PKTINFO is on, so reads report the destination
}

func newDstConn(c *net.UDPConn) *dstConn {
	d := &dstConn{udp: c, oob: make([]byte, 256)}
	d.known = control(c, func(fd uintptr) error {
		return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windows.IP_PKTINFO, 1)
	}) == nil
	return d
}

func (d *dstConn) knowsDst() bool { return d.known }

func (d *dstConn) readFrom(b []byte) (n int, src *net.UDPAddr, dst netip.Addr, err error) {
	var oobn int
	n, oobn, _, src, err = d.udp.ReadMsgUDP(b, d.oob)
	if err != nil || !d.known {
		return
	}
	dst, _ = pktinfoDst(d.oob[:oobn])
	return
}

func (d *dstConn) writeTo(b []byte, addr net.Addr) (int, error) { return d.udp.WriteTo(b, addr) }

func (d *dstConn) close() error { return d.udp.Close() }

func (d *dstConn) localAddr() net.Addr { return d.udp.LocalAddr() }

func (d *dstConn) setReadDeadline(t time.Time) error { return d.udp.SetReadDeadline(t) }

// pktinfoDst picks the destination address out of the control messages of a
// datagram read: each is a WSACMSGHDR followed by its data, and the next one
// starts at the next multiple of the header's alignment, which is that of a
// pointer.
func pktinfoDst(oob []byte) (netip.Addr, bool) {
	hdr := int(unsafe.Sizeof(windows.WSACMSGHDR{}))
	align := int(unsafe.Sizeof(uintptr(0)))
	info := int(unsafe.Sizeof(windows.IN_PKTINFO{}))
	for len(oob) >= hdr {
		h := (*windows.WSACMSGHDR)(unsafe.Pointer(&oob[0]))
		l := int(h.Len)
		if l < hdr || l > len(oob) {
			break
		}
		if h.Level == windows.IPPROTO_IP && h.Type == windows.IP_PKTINFO && l-hdr >= info {
			pi := (*windows.IN_PKTINFO)(unsafe.Pointer(&oob[hdr]))
			return netip.AddrFrom4(pi.Addr), true
		}
		oob = oob[(l+align-1)&^(align-1):]
	}
	return netip.Addr{}, false
}

// setBroadcast lets the socket send to broadcast addresses.
func setBroadcast(c *net.UDPConn) error {
	return control(c, func(fd uintptr) error {
		return windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_BROADCAST, 1)
	})
}
