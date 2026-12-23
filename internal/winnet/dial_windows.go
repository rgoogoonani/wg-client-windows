//go:build windows

package winnet

import (
	"context"
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	ipUnicastIf   = 31 // IP_UNICAST_IF
	ipv6UnicastIf = 31 // IPV6_UNICAST_IF
)

// SetUnicastInterface makes a socket send through one interface,
// regardless of the routing table's preferred route.
func SetUnicastInterface(s windows.Handle, family winipcfg.AddressFamily, index uint32) error {
	if family == windows.AF_INET {
		// IP_UNICAST_IF takes the index in network byte order.
		be := (index&0xff)<<24 | (index&0xff00)<<8 | (index&0xff0000)>>8 | index>>24
		return windows.SetsockoptInt(s, windows.IPPROTO_IP, ipUnicastIf, int(be))
	}
	return windows.SetsockoptInt(s, windows.IPPROTO_IPV6, ipv6UnicastIf, int(index))
}

// ErrNoInterface is returned by InterfaceDialer while it has no interface.
var ErrNoInterface = errors.New("the network interface is not available")

// InterfaceDialer dials IPv4 connections through one interface (the
// physical network, or a VPN adapter), bypassing the capture adapter's
// routes. The interface needs a route for the destination (a default
// route, possibly with a high metric).
type InterfaceDialer struct {
	// Index returns the interface index to use (0: unavailable).
	Index func() uint32
}

// DialContext implements the split engine's Dialer.
func (d InterfaceDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	idx := d.Index()
	if idx == 0 {
		return nil, ErrNoInterface
	}
	nd := net.Dialer{Control: pinTo(idx)}
	// The capture adapter carries no IPv6; prefer IPv4.
	switch network {
	case "tcp":
		network = "tcp4"
	case "udp":
		network = "udp4"
	}
	return nd.DialContext(ctx, network, addr)
}

// ListenPacket implements the split engine's PacketDialer: one UDP socket
// that reaches any peer through the interface.
func (d InterfaceDialer) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	idx := d.Index()
	if idx == 0 {
		return nil, ErrNoInterface
	}
	lc := net.ListenConfig{Control: pinTo(idx)}
	return lc.ListenPacket(ctx, "udp4", ":0")
}

// pinTo returns a socket control function that binds sockets to an interface.
func pinTo(idx uint32) func(network, address string, c syscall.RawConn) error {
	return func(network, _ string, c syscall.RawConn) error {
		fam := winipcfg.AddressFamily(windows.AF_INET)
		if network == "tcp6" || network == "udp6" {
			fam = windows.AF_INET6
		}
		var serr error
		if err := c.Control(func(fd uintptr) { serr = SetUnicastInterface(windows.Handle(fd), fam, idx) }); err != nil {
			return err
		}
		return serr
	}
}
