package gameping

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

var echoSeq atomic.Uint32

func nextSeq() int { return int(echoSeq.Add(1) & 0xffff) }

func echoPayload() []byte {
	b := make([]byte, 24)
	copy(b, "green-ping probe ")
	_, _ = rand.Read(b[15:])
	return b
}

func echoRequest(v6 bool, id, seq int, data []byte) ([]byte, error) {
	var typ icmp.Type = ipv4.ICMPTypeEcho
	if v6 {
		typ = ipv6.ICMPTypeEchoRequest
	}
	return (&icmp.Message{Type: typ, Body: &icmp.Echo{ID: id, Seq: seq, Data: data}}).Marshal(nil)
}

// matchEchoReply reports whether b is the echo reply for seq/data. The
// identifier is not compared: datagram ICMP sockets rewrite it.
func matchEchoReply(v6 bool, b []byte, seq int, data []byte) bool {
	proto := 1
	if v6 {
		proto = 58
	}
	m, err := icmp.ParseMessage(proto, b)
	if err != nil {
		return false
	}
	if m.Type != ipv4.ICMPTypeEchoReply && m.Type != ipv6.ICMPTypeEchoReply {
		return false
	}
	e, ok := m.Body.(*icmp.Echo)
	return ok && e.Seq == seq && bytes.Equal(e.Data, data)
}

// NetstackProber probes through a user space network stack (a tunnel).
type NetstackProber struct {
	Net *netstack.Net
}

// Resolve uses the tunnel's DNS servers.
func (p NetstackProber) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	names, err := p.Net.LookupContextHost(ctx, host)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, n := range names {
		if a, err := netip.ParseAddr(n); err == nil {
			out = append(out, a)
		}
	}
	return out, nil
}

// Ping sends one echo request through the tunnel.
func (p NetstackProber) Ping(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, error) {
	pc, err := p.Net.DialPingAddr(netip.Addr{}, ip)
	if err != nil {
		return 0, err
	}
	defer pc.Close()
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = pc.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = pc.SetDeadline(time.Now()) })
	defer stop()
	v6 := ip.Is6()
	seq, data := nextSeq(), echoPayload()
	req, err := echoRequest(v6, 0, seq, data)
	if err != nil {
		return 0, err
	}
	watch := startWatch()
	if _, err := pc.Write(req); err != nil {
		return 0, err
	}
	buf := make([]byte, 1500)
	for {
		n, err := pc.Read(buf)
		if err != nil {
			return 0, err
		}
		if matchEchoReply(v6, buf[:n], seq, data) {
			return watch.elapsed(), nil
		}
	}
}

// Connect measures a TCP handshake through the tunnel.
func (p NetstackProber) Connect(ctx context.Context, ap netip.AddrPort, timeout time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	watch := startWatch()
	c, err := p.Net.DialContextTCPAddrPort(ctx, ap)
	if err != nil {
		return watch.elapsed(), err
	}
	rtt := watch.elapsed()
	c.Close()
	return rtt, nil
}

// UDPEcho sends one datagram through the tunnel and waits for a reply.
func (p NetstackProber) UDPEcho(ctx context.Context, ap netip.AddrPort, timeout time.Duration) (time.Duration, error) {
	c, err := p.Net.DialUDPAddrPort(netip.AddrPort{}, ap)
	if err != nil {
		return 0, err
	}
	return udpRoundTrip(ctx, c, timeout)
}

// udpRoundTrip writes a probe on c and waits for any datagram back. A fresh
// socket is used per probe so beacons that rate limit per source port
// answer every probe.
func udpRoundTrip(ctx context.Context, c net.Conn, timeout time.Duration) (time.Duration, error) {
	defer c.Close()
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	watch := startWatch()
	if _, err := c.Write(echoPayload()); err != nil {
		return 0, err
	}
	buf := make([]byte, 1500)
	if _, err := c.Read(buf); err != nil {
		return 0, err
	}
	return watch.elapsed(), nil
}

// DirectProber probes with the operating system's network stack.
type DirectProber struct {
	// LocalAddr, when valid, is used as the source address (on Windows this
	// selects the interface: the tunnel, or the physical network to bypass
	// an active tunnel).
	LocalAddr netip.Addr
	// Control is applied to TCP sockets (for example to bind them to the
	// physical interface).
	Control func(network, address string, c syscall.RawConn) error
	// Lookup, when set, finds names instead of the system resolver.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
}

// Resolve finds the addresses of a name.
func (p DirectProber) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if p.Lookup != nil {
		return p.Lookup(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// Ping sends one echo request with the OS (see icmp_*.go).
func (p DirectProber) Ping(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, error) {
	return osPing(ctx, p.LocalAddr, ip, timeout)
}

// Connect measures a TCP handshake.
func (p DirectProber) Connect(ctx context.Context, ap netip.AddrPort, timeout time.Duration) (time.Duration, error) {
	d := net.Dialer{Timeout: timeout, Control: chainControl(p.Control, fastRefuse)}
	if p.LocalAddr.IsValid() && p.LocalAddr.Is4() == ap.Addr().Is4() {
		d.LocalAddr = &net.TCPAddr{IP: p.LocalAddr.AsSlice()}
	}
	watch := startWatch()
	c, err := d.DialContext(ctx, "tcp", ap.String())
	if err != nil {
		el := watch.elapsed()
		// Windows retries a refused connect twice, 500 ms apart, unless
		// fastRefuse took effect; such a slow refusal says nothing about
		// the round trip.
		if IsRefused(err) && el > refusedRetryDelay {
			return 0, err
		}
		return el, err
	}
	rtt := watch.elapsed()
	c.Close()
	return rtt, nil
}

func chainControl(fs ...func(network, address string, c syscall.RawConn) error) func(network, address string, c syscall.RawConn) error {
	var use []func(network, address string, c syscall.RawConn) error
	for _, f := range fs {
		if f != nil {
			use = append(use, f)
		}
	}
	switch len(use) {
	case 0:
		return nil
	case 1:
		return use[0]
	}
	return func(network, address string, c syscall.RawConn) error {
		for _, f := range use {
			if err := f(network, address, c); err != nil {
				return err
			}
		}
		return nil
	}
}

// UDPEcho sends one datagram and waits for a reply.
func (p DirectProber) UDPEcho(ctx context.Context, ap netip.AddrPort, timeout time.Duration) (time.Duration, error) {
	d := net.Dialer{Timeout: timeout, Control: p.Control}
	if p.LocalAddr.IsValid() && p.LocalAddr.Is4() == ap.Addr().Is4() {
		d.LocalAddr = &net.UDPAddr{IP: p.LocalAddr.AsSlice()}
	}
	c, err := d.DialContext(ctx, "udp", ap.String())
	if err != nil {
		return 0, err
	}
	return udpRoundTrip(ctx, c, timeout)
}

// ErrICMPUnavailable is returned when this system cannot send ICMP.
var ErrICMPUnavailable = errors.New("ICMP is not available")

func errTimeout(ip netip.Addr) error {
	return &timeoutError{fmt.Sprintf("no echo reply from %s", ip)}
}

type timeoutError struct{ msg string }

func (e *timeoutError) Error() string { return e.msg }
func (e *timeoutError) Timeout() bool { return true }

// ProberFor returns a prober that measures through an established
// connection: its private network stack, or the system stack with the
// tunnel address as source (and sockets bound to the tunnel and names found
// through it when the connection offers SocketControl and Lookup).
// It returns nil when c offers neither.
func ProberFor(c any) Prober {
	if n, ok := c.(interface{ Net() *netstack.Net }); ok && n.Net() != nil {
		return NetstackProber{Net: n.Net()}
	}
	if a, ok := c.(interface{ TunnelAddr() netip.Addr }); ok && a.TunnelAddr().IsValid() {
		p := DirectProber{LocalAddr: a.TunnelAddr()}
		// Test connections have no routes into them: sockets are bound.
		if s, ok := c.(interface {
			SocketControl() func(network, address string, c syscall.RawConn) error
		}); ok {
			p.Control = s.SocketControl()
		}
		if l, ok := c.(interface {
			Lookup() func(ctx context.Context, host string) ([]netip.Addr, error)
		}); ok {
			p.Lookup = l.Lookup()
		}
		return p
	}
	return nil
}
