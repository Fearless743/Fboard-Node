package faketcp

import (
	"net"
	"net/netip"
	"strconv"

	core "github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/core"
)

// tcpAddrConn wraps a Fake-TCP/smux stream so xray-core sees standard
// *net.TCPAddr LocalAddr/RemoteAddr values. xray's DestinationFromAddr panics
// on unknown net.Addr implementations (the raw transport uses *core.PeerAddr).
type tcpAddrConn struct {
	net.Conn
	localAddr  net.Addr
	remoteAddr net.Addr
}

func (c *tcpAddrConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *tcpAddrConn) RemoteAddr() net.Addr { return c.remoteAddr }

func wrapStreamConn(conn net.Conn, fallbackLocal netip.Addr, fallbackPort int) net.Conn {
	local := toTCPAddr(conn.LocalAddr(), fallbackLocal, fallbackPort)
	remote := toTCPAddr(conn.RemoteAddr(), netip.IPv4Unspecified(), 0)
	return &tcpAddrConn{Conn: conn, localAddr: local, remoteAddr: remote}
}

func toTCPAddr(addr net.Addr, fallbackIP netip.Addr, fallbackPort int) *net.TCPAddr {
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a
	case *core.PeerAddr:
		if a == nil {
			break
		}
		ip := a.IP
		if !ip.IsValid() {
			ip = fallbackIP
		}
		return &net.TCPAddr{IP: net.IP(ip.AsSlice()), Port: int(a.Port)}
	}
	if addr != nil {
		if host, portStr, err := net.SplitHostPort(addr.String()); err == nil {
			if ip := net.ParseIP(host); ip != nil {
				if port, err := strconv.Atoi(portStr); err == nil {
					return &net.TCPAddr{IP: ip, Port: port}
				}
			}
		}
	}
	ip := fallbackIP
	if !ip.IsValid() {
		ip = netip.IPv4Unspecified()
	}
	return &net.TCPAddr{IP: net.IP(ip.AsSlice()), Port: fallbackPort}
}
