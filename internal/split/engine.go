package split

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/rgoogoonani/wg-client-windows/internal/stats"
)

// Dialer opens outbound connections ("tcp" or "udp").
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// PacketDialer is implemented by dialers that can open one UDP socket for
// many peers. Programs then keep one public port for all of them (what
// games, voice chat and calls need), instead of one per server.
type PacketDialer interface {
	ListenPacket(ctx context.Context) (net.PacketConn, error)
}

// Pinger sends one echo request and waits for the reply.
type Pinger interface {
	Ping(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, error)
}

// Owner finds the program that owns a local socket of the capture adapter.
type Owner interface {
	Lookup(network string, local netip.AddrPort) (App, bool)
}

// Options configure an Engine.
type Options struct {
	// Device is the capture adapter.
	Device tun.Device
	MTU    int
	// DNSAddr is the resolver address given to the capture adapter; queries
	// to it are answered by the engine.
	DNSAddr netip.Addr
	VPN     Dialer
	Direct  Dialer
	// PingVPN and PingDirect carry echo requests (ping); without them pings
	// get no answer.
	PingVPN, PingDirect Pinger
	Owner               Owner
	Rules               *Rules
	DNS                 DNSConfig
	Logf                func(string, ...any)
}

// Engine is a running split tunnel.
type Engine struct {
	opts    Options
	stack   *stack.Stack
	ep      *channel.Endpoint
	rules   atomic.Pointer[Rules]
	learned DomainSet
	dns     *dnsProxy

	mu   sync.Mutex
	apps map[string]*appCounter
	// open are the outside connections, closed together with the engine.
	open map[io.Closer]struct{}
	udp  map[udpKey]*udpSession

	pings  chan struct{} // limits pings in flight
	flows  atomic.Int64
	errLog errLimiter
	cancel context.CancelFunc
	wg     sync.WaitGroup
	closed atomic.Bool
}

type appCounter struct {
	rx, tx atomic.Uint64
}

const nicID = 1

// devOffset is the headroom kept in front of packets for the device (Linux
// TUN with offloads needs a virtio header).
const devOffset = 16

// Start creates the user space stack and begins forwarding.
func Start(opts Options) (*Engine, error) {
	if opts.Device == nil || opts.VPN == nil || opts.Direct == nil || opts.Rules == nil {
		return nil, errors.New("split: missing options")
	}
	if opts.MTU <= 0 {
		opts.MTU = 1420
	}
	if opts.Owner == nil {
		opts.Owner = noOwner{}
	}
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		HandleLocal:        false,
	})
	sack := tcpip.TCPSACKEnabled(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	// The real endpoints live in the operating system; do not hold on to
	// closed connections (a program may reuse the same port quickly).
	tw := tcpip.TCPTimeWaitTimeoutOption(time.Second)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &tw)
	ep := channel.New(1024, uint32(opts.MTU), "")
	if err := s.CreateNIC(nicID, ep); err != nil {
		return nil, fmt.Errorf("split: create NIC: %v", err)
	}
	// Accept packets for every destination.
	s.SetPromiscuousMode(nicID, true)
	s.SetSpoofing(nicID, true)
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	e := &Engine{opts: opts, stack: s, ep: ep, apps: map[string]*appCounter{}, open: map[io.Closer]struct{}{}, udp: map[udpKey]*udpSession{}, pings: make(chan struct{}, 64)}
	e.rules.Store(opts.Rules)
	e.dns = newDNSProxy(e, opts.DNS)

	tcpFwd := tcp.NewForwarder(s, 0, 2048, e.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(s, e.handleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	e.wg.Add(2)
	go e.readDevice()
	go e.writeDevice(ctx)
	return e, nil
}

// SetRules replaces the routing rules (new flows only).
func (e *Engine) SetRules(r *Rules) { e.rules.Store(r) }

// Close stops forwarding. The device is closed by the caller.
func (e *Engine) Close() {
	if e.closed.Swap(true) {
		return
	}
	e.cancel()
	e.mu.Lock()
	open := e.open
	e.open = nil
	e.mu.Unlock()
	for c := range open {
		c.Close()
	}
	e.stack.Close()
	e.ep.Close()
}

// track registers an outside connection; it reports false (and closes c)
// when the engine is already closed.
func (e *Engine) track(c io.Closer) bool {
	e.mu.Lock()
	ok := e.open != nil
	if ok {
		e.open[c] = struct{}{}
	}
	e.mu.Unlock()
	if !ok {
		c.Close()
	}
	return ok
}

func (e *Engine) untrack(c io.Closer) {
	e.mu.Lock()
	delete(e.open, c)
	e.mu.Unlock()
}

// Wait waits for the packet pumps to finish (after the device is closed).
func (e *Engine) Wait() { e.wg.Wait() }

// Apps returns cumulative VPN usage per program.
func (e *Engine) Apps() map[string]stats.Counter {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]stats.Counter, len(e.apps))
	for k, v := range e.apps {
		out[k] = stats.Counter{Rx: v.rx.Load(), Tx: v.tx.Load()}
	}
	return out
}

// Flows returns the number of open flows.
func (e *Engine) Flows() int64 { return e.flows.Load() }

func (e *Engine) counter(app App, known bool) *appCounter {
	name := app.Name
	if !known || name == "" {
		name = "other"
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	c := e.apps[name]
	if c == nil {
		c = &appCounter{}
		e.apps[name] = c
	}
	return c
}

func (e *Engine) readDevice() {
	defer e.wg.Done()
	batch := e.opts.Device.BatchSize()
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, devOffset+65535)
	}
	sizes := make([]int, batch)
	for {
		n, err := e.opts.Device.Read(bufs, sizes, devOffset)
		if err != nil {
			if !e.closed.Load() && !errors.Is(err, tun.ErrTooManySegments) {
				e.opts.Logf("split: capture adapter read: %v", err)
			}
			if errors.Is(err, tun.ErrTooManySegments) {
				continue
			}
			return
		}
		for i := 0; i < n; i++ {
			pkt := bufs[i][devOffset : devOffset+sizes[i]]
			if len(pkt) == 0 || e.closed.Load() {
				continue
			}
			if isEchoRequest(pkt) && !e.toUs(pkt) {
				e.handlePing(pkt)
				continue
			}
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
			switch pkt[0] >> 4 {
			case 4:
				e.ep.InjectInbound(header.IPv4ProtocolNumber, pb)
			case 6:
				e.ep.InjectInbound(header.IPv6ProtocolNumber, pb)
			}
			pb.DecRef()
		}
	}
}

func (e *Engine) writeDevice(ctx context.Context) {
	defer e.wg.Done()
	out := make([]byte, devOffset+65535)
	buf := make([][]byte, 1)
	for {
		pkt := e.ep.ReadContext(ctx)
		if pkt.IsNil() {
			return
		}
		v := pkt.ToView()
		pkt.DecRef()
		n := copy(out[devOffset:], v.AsSlice())
		v.Release()
		buf[0] = out[:devOffset+n]
		if _, err := e.opts.Device.Write(buf, devOffset); err != nil && !e.closed.Load() {
			e.opts.Logf("split: capture adapter write: %v", err)
		}
	}
}

func addrOf(a tcpip.Address) netip.Addr {
	ip, _ := netip.AddrFromSlice(a.AsSlice())
	return ip.Unmap()
}

func (e *Engine) route(network string, src, dst netip.AddrPort) (Route, App, bool) {
	app, known := e.opts.Owner.Lookup(network, src)
	return e.rules.Load().Decide(app, known, dst.Addr(), &e.learned), app, known
}

func (e *Engine) dialer(r Route) Dialer {
	if r == RouteDirect {
		return e.opts.Direct
	}
	return e.opts.VPN
}

func (e *Engine) handleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	src := netip.AddrPortFrom(addrOf(id.RemoteAddress), id.RemotePort)
	dst := netip.AddrPortFrom(addrOf(id.LocalAddress), id.LocalPort)
	go func() {
		if dst.Addr() == e.opts.DNSAddr && dst.Port() == 53 {
			var wq waiter.Queue
			ep, err := r.CreateEndpoint(&wq)
			if err != nil {
				r.Complete(true)
				return
			}
			r.Complete(false)
			e.dns.serveTCP(gonet.NewTCPConn(&wq, ep))
			return
		}
		route, app, known := e.route("tcp", src, dst)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		out, err := e.dialer(route).DialContext(ctx, "tcp", dst.String())
		cancel()
		if err != nil {
			e.logErr("split: %s: tcp %s via %s failed: %v", appName(app, known), dst, route, err)
			r.Complete(true)
			return
		}
		var wq waiter.Queue
		ep, terr := r.CreateEndpoint(&wq)
		if terr != nil {
			out.Close()
			r.Complete(true)
			return
		}
		r.Complete(false)
		in := gonet.NewTCPConn(&wq, ep)
		if !e.track(out) {
			in.Close()
			return
		}
		defer e.untrack(out)
		var c *appCounter
		if route == RouteVPN {
			c = e.counter(app, known)
		}
		e.flows.Add(1)
		defer e.flows.Add(-1)
		relayTCP(in, out, c)
	}()
}

type closeWriter interface{ CloseWrite() error }

// countReader counts bytes while they flow, so usage of long connections
// (downloads, games) shows up at once.
type countReader struct {
	io.Reader
	n *atomic.Uint64
}

func (r countReader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	r.n.Add(uint64(n))
	return n, err
}

// halfClosedIdle ends connections whose other side stays silent after one
// side has finished (a program that is gone never answers).
var halfClosedIdle = 5 * time.Minute

// idleReader gives up when nothing arrives for a while after half was set.
type idleReader struct {
	net.Conn
	half *atomic.Bool
}

func (r idleReader) Read(b []byte) (int, error) {
	if r.half.Load() {
		_ = r.Conn.SetReadDeadline(time.Now().Add(halfClosedIdle))
	}
	return r.Conn.Read(b)
}

// relayTCP copies both ways, propagating half-closes; a broken side ends
// both.
func relayTCP(in *gonet.TCPConn, out net.Conn, c *appCounter) {
	if c == nil {
		c = &appCounter{} // direct: not counted
	}
	var half atomic.Bool
	pipe := func(to, from net.Conn, n *atomic.Uint64) {
		_, err := io.Copy(to, countReader{idleReader{from, &half}, n})
		if err != nil {
			in.Close()
			out.Close()
			return
		}
		if cw, ok := to.(closeWriter); !ok || cw.CloseWrite() != nil {
			to.Close()
		}
		half.Store(true)
		_ = to.SetReadDeadline(time.Now().Add(halfClosedIdle))
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		pipe(out, in, &c.tx) // app -> internet
	}()
	pipe(in, out, &c.rx) // internet -> app
	wg.Wait()
	in.Close()
	out.Close()
}

// udpIdle closes UDP flows without traffic.
var udpIdle = 2 * time.Minute

func (e *Engine) handleUDP(r *udp.ForwarderRequest) {
	id := r.ID()
	src := netip.AddrPortFrom(addrOf(id.RemoteAddress), id.RemotePort)
	dst := netip.AddrPortFrom(addrOf(id.LocalAddress), id.LocalPort)
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		return
	}
	in := gonet.NewUDPConn(e.stack, &wq, ep)
	go func() {
		if dst.Addr() == e.opts.DNSAddr && dst.Port() == 53 {
			e.dns.serveUDP(in)
			return
		}
		route, app, known := e.route("udp", src, dst)
		var c *appCounter
		if route == RouteVPN {
			c = e.counter(app, known)
		}
		if pd, ok := e.dialer(route).(PacketDialer); ok {
			ses, err := e.udpSession(udpKey{src, route, app.PID}, pd, c)
			if err != nil {
				e.logErr("split: %s: udp %s via %s failed: %v", appName(app, known), dst, route, err)
				in.Close()
				return
			}
			ses.serve(in, dst)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, err := e.dialer(route).DialContext(ctx, "udp", dst.String())
		cancel()
		if err != nil {
			e.logErr("split: %s: udp %s via %s failed: %v", appName(app, known), dst, route, err)
			in.Close()
			return
		}
		if !e.track(out) {
			in.Close()
			return
		}
		defer e.untrack(out)
		e.flows.Add(1)
		defer e.flows.Add(-1)
		relayUDP(in, out, c)
	}()
}

func relayUDP(in, out net.Conn, c *appCounter) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var once sync.Once
	closeBoth := func() { once.Do(func() { in.Close(); out.Close() }) }
	pump := func(from, to net.Conn, count *atomic.Uint64) {
		defer closeBoth()
		buf := make([]byte, 65535)
		for {
			_ = from.SetReadDeadline(time.Now().Add(udpIdle))
			n, err := from.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, last.Load())) < udpIdle {
					continue
				}
				return
			}
			last.Store(time.Now().UnixNano())
			if _, err := to.Write(buf[:n]); err != nil {
				return
			}
			if count != nil {
				count.Add(uint64(n))
			}
		}
	}
	var tx, rx *atomic.Uint64
	if c != nil {
		tx, rx = &c.tx, &c.rx
	}
	go pump(in, out, tx)
	pump(out, in, rx)
}

func appName(app App, known bool) string {
	if !known || app.Name == "" {
		return "unknown program"
	}
	return app.Name
}

// errLimiter keeps the log readable when every connection fails: a few
// messages, then a count once a minute.
type errLimiter struct {
	mu      sync.Mutex
	window  time.Time
	n       int
	dropped int
}

const errsPerMinute = 6

func (l *errLimiter) allow(now time.Time) (ok bool, dropped int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.window) > time.Minute {
		dropped = l.dropped
		l.window, l.n, l.dropped = now, 0, 0
	}
	if l.n >= errsPerMinute {
		l.dropped++
		return false, dropped
	}
	l.n++
	return true, dropped
}

func (e *Engine) logErr(format string, args ...any) {
	if e.closed.Load() {
		return
	}
	ok, dropped := e.errLog.allow(time.Now())
	if dropped > 0 {
		e.opts.Logf("split: %d more errors in the last minute", dropped)
	}
	if ok {
		e.opts.Logf(format, args...)
	}
}

type noOwner struct{}

func (noOwner) Lookup(string, netip.AddrPort) (App, bool) { return App{}, false }
