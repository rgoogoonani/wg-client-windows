package awg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// NetTunnel is a complete AmneziaWG tunnel that runs in user space on a
// private network stack. It needs no driver and no privileges and touches no
// system routes; connections are made with DialContext.
//
// It is used for testing configs ("test all"), by the split tunnel engine
// and by tests.
type NetTunnel struct {
	cfg  *config.WGConfig
	dev  *device.Device
	tnet *netstack.Net
	bind conn.Bind
	logf func(string, ...any)

	mu       sync.Mutex
	resolved map[int]netip.AddrPort
	done     chan struct{}
	closed   bool
	err      error
}

// NetTunnelOptions customises NewNetTunnel.
type NetTunnelOptions struct {
	// Bind overrides the UDP bind (default conn.NewDefaultBind()).
	Bind conn.Bind
	// MTU overrides the config MTU.
	MTU  int
	Logf func(string, ...any)
	// Verbose enables amneziawg-go debug logging.
	Verbose bool
	// AfterUp is called with the bind once the device is up (e.g. to bind
	// its socket to the physical interface on Windows).
	AfterUp func(conn.Bind)
}

// NewNetTunnel resolves endpoints and starts a user space tunnel.
func NewNetTunnel(ctx context.Context, cfg *config.WGConfig, opts NetTunnelOptions) (*NetTunnel, error) {
	resolved, err := ResolvePeers(ctx, cfg)
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	for _, p := range cfg.Interface.Addresses {
		addrs = append(addrs, p.Addr())
	}
	mtu := cfg.EffectiveMTU()
	if opts.MTU > 0 {
		mtu = opts.MTU
	}
	dns := cfg.Interface.DNS
	if len(dns) == 0 {
		dns = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	tdev, tnet, err := netstack.CreateNetTUN(addrs, dns, mtu)
	if err != nil {
		return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "creating network stack: %v", err)
	}
	bind := opts.Bind
	if bind == nil {
		bind = conn.NewDefaultBind()
	}
	dev := device.NewDevice(tdev, bind, NewLogger(opts.Logf, opts.Verbose))
	if err := dev.IpcSet(cfg.ToUAPI(resolved)); err != nil {
		dev.Close()
		return nil, tunnel.Fatalf(tunnel.CodeConfigInvalid, "the config was rejected: %v", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "starting tunnel: %v", err)
	}
	if opts.AfterUp != nil {
		opts.AfterUp(bind)
	}
	t := &NetTunnel{cfg: cfg, dev: dev, tnet: tnet, bind: bind, logf: opts.Logf, resolved: resolved, done: make(chan struct{})}
	go func() {
		<-dev.Wait()
		t.mu.Lock()
		if !t.closed && t.err == nil {
			t.err = errors.New("the AmneziaWG device stopped")
		}
		t.mu.Unlock()
		close(t.done)
	}()
	return t, nil
}

// Net exposes the private network stack.
func (t *NetTunnel) Net() *netstack.Net { return t.tnet }

// Bind returns the UDP bind used by the device.
func (t *NetTunnel) Bind() conn.Bind { return t.bind }

// Device returns the underlying device.
func (t *NetTunnel) Device() *device.Device { return t.dev }

// Stats returns cumulative counters.
func (t *NetTunnel) Stats() DeviceStats {
	s, err := t.dev.IpcGet()
	if err != nil {
		return DeviceStats{}
	}
	return ParseIpcGet(s)
}

// Snapshot implements tunnel.Conn.
func (t *NetTunnel) Snapshot() tunnel.Snapshot {
	s := t.Stats()
	snap := tunnel.Snapshot{Rx: s.Rx, Tx: s.Tx, LastHandshake: s.LastHandshake}
	if len(t.cfg.Interface.Addresses) > 0 {
		snap.LocalIP = t.cfg.Interface.Addresses[0].Addr().String()
	}
	return snap
}

// Done implements tunnel.Conn.
func (t *NetTunnel) Done() <-chan struct{} { return t.done }

// Err implements tunnel.Conn.
func (t *NetTunnel) Err() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.err
}

// Refresh re-resolves endpoint names and updates the device if they changed.
func (t *NetTunnel) Refresh() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15e9)
	defer cancel()
	resolved, err := ResolvePeers(ctx, t.cfg)
	if err != nil {
		return err
	}
	t.mu.Lock()
	changed := endpointsChanged(t.resolved, resolved)
	t.resolved = resolved
	t.mu.Unlock()
	if !changed {
		return nil
	}
	return t.dev.IpcSet(endpointUAPI(t.cfg, resolved))
}

// DialContext dials through the tunnel. Host names are resolved with the
// tunnel's DNS servers.
func (t *NetTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return t.tnet.DialContext(ctx, network, address)
}

// DialAddrPort dials an already resolved address through the tunnel.
func (t *NetTunnel) DialAddrPort(ctx context.Context, network string, ap netip.AddrPort) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
		return t.tnet.DialContextTCPAddrPort(ctx, ap)
	case "udp", "udp4", "udp6":
		return t.tnet.DialUDPAddrPort(netip.AddrPort{}, ap)
	}
	return nil, fmt.Errorf("unsupported network %q", network)
}

// Close stops the tunnel.
func (t *NetTunnel) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	t.mu.Unlock()
	t.dev.Close()
	return nil
}

var _ tunnel.Conn = (*NetTunnel)(nil)

// hostPort is a tiny helper used by tests.
func hostPort(a netip.Addr, port int) string { return net.JoinHostPort(a.String(), strconv.Itoa(port)) }
