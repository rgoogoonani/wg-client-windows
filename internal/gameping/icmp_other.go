//go:build !windows

package gameping

import (
	"context"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/icmp"
)

// osPing uses an unprivileged ICMP datagram socket when the system allows
// it and a raw socket otherwise.
func osPing(ctx context.Context, src, ip netip.Addr, timeout time.Duration) (time.Duration, error) {
	v6 := ip.Is6()
	laddr := "0.0.0.0"
	if v6 {
		laddr = "::"
	}
	if src.IsValid() {
		laddr = src.String()
	}
	var (
		c   *icmp.PacketConn
		err error
		raw bool
	)
	if v6 {
		c, err = icmp.ListenPacket("udp6", laddr)
		if err != nil {
			c, err = icmp.ListenPacket("ip6:ipv6-icmp", laddr)
			raw = true
		}
	} else {
		c, err = icmp.ListenPacket("udp4", laddr)
		if err != nil {
			c, err = icmp.ListenPacket("ip4:icmp", laddr)
			raw = true
		}
	}
	if err != nil {
		return 0, ErrICMPUnavailable
	}
	defer c.Close()
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	seq, data := nextSeq(), echoPayload()
	req, err := echoRequest(v6, 0x5747, seq, data)
	if err != nil {
		return 0, err
	}
	var dst net.Addr = &net.UDPAddr{IP: ip.AsSlice()}
	if raw {
		dst = &net.IPAddr{IP: ip.AsSlice()}
	}
	start := time.Now()
	if _, err := c.WriteTo(req, dst); err != nil {
		return 0, err
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return 0, errTimeout(ip)
			}
			return 0, err
		}
		if fromIP(from) != ip.Unmap() {
			continue
		}
		if matchEchoReply(v6, buf[:n], seq, data) {
			return time.Since(start), nil
		}
	}
}

func fromIP(a net.Addr) netip.Addr {
	var ip net.IP
	switch v := a.(type) {
	case *net.UDPAddr:
		ip = v.IP
	case *net.IPAddr:
		ip = v.IP
	}
	addr, _ := netip.AddrFromSlice(ip)
	return addr.Unmap()
}

const refusedRetryDelay = time.Second

func isOSRefused(error) bool { return false }
