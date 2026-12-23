//go:build windows

package awg

import (
	"context"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/rgoogoonani/wg-client-windows/internal/firewall"
	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
	"github.com/rgoogoonani/wg-client-windows/internal/split"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
	"github.com/rgoogoonani/wg-client-windows/internal/winnet"
)

// Capture adapter addressing (benchmark range, never routed on the
// internet).
var (
	CapturePrefix = netip.MustParsePrefix("198.18.0.1/30")
	CaptureDNS    = netip.MustParseAddr("198.18.0.2")
)

// SplitTunnel routes per application: a capture adapter takes the default
// route and the split engine sends each flow through the VPN (the user
// space AmneziaWG tunnel, or OpenVPN's adapter) or directly over the
// physical network.
type SplitTunnel struct {
	vpn    tunnel.Conn
	vpnNet *netstack.Net // AmneziaWG only
	// vpnDialer reaches the VPN when it has no private stack (OpenVPN).
	vpnDialer split.Dialer
	repin     func()
	capture   tun.Device
	luid      winipcfg.LUID
	engine    *split.Engine
	direct    split.Dialer
	diag      *diag
	watch     *winnet.DefaultRouteWatcher
	logf      func(string, ...any)

	physIndex atomic.Uint32
	physDNS   winnet.PhysicalDNS
	reach     func() *split.PrefixSet
	mu        sync.Mutex
	closed    bool
}

// selfPID is the program that runs the engine (the service). Its own
// connections never go through the capture adapter's VPN route, which
// would loop. End-to-end tests run the engine inside the test program
// they route, so they clear it.
var selfPID = uint32(os.Getpid())

// RulesFor converts settings into split rules.
func RulesFor(req *tunnel.Request) *split.Rules {
	s := req.Settings.Split
	r := &split.Rules{Mode: s.Mode, Apps: s.Apps, IranDomains: s.BypassIranDomains, SelfPID: selfPID, SelfPaths: firewall.AlwaysPermit}
	if s.BypassIranIPs {
		r.Iran = split.Iran()
	}
	return r
}

// NeedsSplit reports whether a request needs the split engine (per-app
// rules or Iranian ranges sent directly).
func NeedsSplit(req *tunnel.Request) bool { return req.NeedsSplitEngine() }

// StartSplitTunnel brings up the per-application AmneziaWG tunnel.
func StartSplitTunnel(ctx context.Context, req *tunnel.Request) (*SplitTunnel, error) {
	cfg := req.Parsed.WG
	eff := Derive(cfg, req.Settings)
	t := &SplitTunnel{logf: req.Logf}
	if t.logf == nil {
		t.logf = func(string, ...any) {}
	}
	if !eff.FullV4 {
		reach := split.NewPrefixSet(eff.Reach)
		t.reach = func() *split.PrefixSet { return reach }
	}
	ok := false
	defer func() {
		if !ok {
			t.teardown()
		}
	}()

	pin := func(b conn.Bind) {
		binder, _ := b.(conn.BindSocketToInterface)
		idx := t.physIndex.Load()
		if binder == nil || idx == 0 {
			return
		}
		if err := binder.BindSocketToInterface4(idx, false); err != nil {
			t.logf("binding the VPN socket to interface %d failed: %v", idx, err)
		}
	}
	var watchErr error
	vpn, err := NewNetTunnel(ctx, cfg, NetTunnelOptions{
		Logf: t.logf,
		MTU:  eff.MTU,
		AfterUp: func(b conn.Bind) {
			t.repin = func() { pin(b) }
			watchErr = t.watchNetwork()
		},
		Rebound: pin,
	})
	if err != nil {
		return nil, err
	}
	t.vpn, t.vpnNet = vpn, vpn.Net()
	if watchErr != nil {
		return nil, watchErr
	}
	path := vpnPath{dialer: vpn.Dialer(), pinger: gameping.NetstackProber{Net: vpn.Net()}, dns: split.Servers(eff.ReachableDNS()...)}
	if err := t.startCapture(req, path, eff.MTU); err != nil {
		return nil, err
	}
	ok = true
	t.logf("split tunnel %q is up (mode %s, iran bypass ips=%v domains=%v)", req.Name, req.Settings.Split.Mode, req.Settings.Split.BypassIranIPs, req.Settings.Split.BypassIranDomains)
	return t, nil
}

// vpnPath is how the split engine uses a VPN.
type vpnPath struct {
	dialer split.Dialer
	pinger split.Pinger
	dns    func() []netip.AddrPort
}

// SplitVPN is a VPN connection that lets the split engine choose what goes
// through it (OpenVPN).
type SplitVPN interface {
	tunnel.Conn
	// SplitDialer reaches the internet through the VPN's adapter; nil when
	// the connection was not made for it.
	SplitDialer() split.Dialer
	SplitPinger() split.Pinger
	// SplitDNS lists the VPN's resolvers (nil: none announced).
	SplitDNS() []netip.AddrPort
	// SplitReach lists what the server carries (nil: everything).
	SplitReach() []netip.Prefix
}

// StartSplitWith runs the split engine in front of an already started VPN
// connection. The caller still owns the connection when it fails.
func StartSplitWith(req *tunnel.Request, vpn SplitVPN, mtu int) (*SplitTunnel, error) {
	dialer := vpn.SplitDialer()
	if dialer == nil {
		return nil, tunnel.Fatalf(tunnel.CodeTunnelFailed, "per-app routing is not available for this OpenVPN connection")
	}
	t := &SplitTunnel{logf: req.Logf, vpn: vpn, vpnDialer: dialer}
	if t.logf == nil {
		t.logf = func(string, ...any) {}
	}
	fail := func(err error) (*SplitTunnel, error) {
		t.vpn = nil
		t.teardown()
		return nil, err
	}
	// What the server carries is known once it is connected, and may
	// change when it reconnects.
	var last []netip.Prefix
	var set *split.PrefixSet
	var mu sync.Mutex
	t.reach = func() *split.PrefixSet {
		mu.Lock()
		defer mu.Unlock()
		if now := vpn.SplitReach(); !slices.Equal(now, last) {
			last, set = now, nil
			if now != nil {
				set = split.NewPrefixSet(now)
			}
		}
		return set
	}
	custom := customDNS(req)
	dns := func() []netip.AddrPort {
		list := custom
		if list == nil {
			list = vpn.SplitDNS()
		}
		if list == nil {
			list = split.DefaultVPNDNS
		}
		if set := t.reach(); set != nil {
			list = slices.DeleteFunc(slices.Clone(list), func(a netip.AddrPort) bool { return !set.Contains(a.Addr()) })
		}
		return list
	}
	if err := t.watchNetwork(); err != nil {
		return fail(err)
	}
	if err := t.startCapture(req, vpnPath{dialer: dialer, pinger: vpn.SplitPinger(), dns: dns}, mtu); err != nil {
		return fail(err)
	}
	t.logf("split tunnel %q is up over OpenVPN (mode %s)", req.Name, req.Settings.Split.Mode)
	return t, nil
}

// customDNS returns the user's own IPv4 resolvers (nil: none set).
func customDNS(req *tunnel.Request) []netip.AddrPort {
	var out []netip.AddrPort
	for _, a := range req.Settings.DNSServers() {
		if a.Is4() {
			out = append(out, netip.AddrPortFrom(a, 53))
		}
	}
	return out
}

// watchNetwork follows the physical network: which interface it is, and
// its DNS servers.
func (t *SplitTunnel) watchNetwork() error {
	watch, err := winnet.WatchDefaultRoute(func() {
		idx, _, err := winnet.DefaultInterface(windows.AF_INET)
		t.physDNS.Reset()
		if err != nil || idx == 0 {
			return
		}
		if t.physIndex.Swap(idx) != idx {
			t.logf("the physical network is interface #%d", idx)
		}
		if t.repin != nil {
			t.repin()
		}
	})
	if err != nil {
		return tunnel.Errorf(tunnel.CodeTunnelFailed, "watching routes failed: %v", err)
	}
	t.watch = watch
	return nil
}

// startCapture creates the capture adapter and starts the split engine.
func (t *SplitTunnel) startCapture(req *tunnel.Request, vpn vpnPath, mtu int) error {
	nt, err := createWintun(AdapterName, mtu)
	if err != nil {
		return err
	}
	t.capture = nt
	t.luid = winipcfg.LUID(nt.LUID())
	if err := firewall.Enable(firewall.Options{
		TunLUIDs:    []uint64{uint64(t.luid)},
		AllowLAN:    req.Settings.AllowLAN,
		RestrictDNS: true,
		DNSServers:  []netip.Addr{CaptureDNS},
		BlockIPv6:   true,
	}); err != nil {
		return tunnel.Errorf(tunnel.CodeTunnelFailed, "enabling firewall rules failed: %v", err)
	}
	winnet.InterfaceReady(t.luid, 5*time.Second)
	spec := &winnet.Spec{
		Addresses:    []netip.Prefix{CapturePrefix},
		Routes:       []winnet.Route{{Dst: netip.MustParsePrefix("0.0.0.0/1")}, {Dst: netip.MustParsePrefix("128.0.0.0/1")}},
		DNS:          []netip.Addr{CaptureDNS},
		MTU:          mtu,
		LowestMetric: true,
	}
	if err := winnet.Configure(windows.AF_INET, t.luid, spec); err != nil {
		return tunnel.Errorf(tunnel.CodeTunnelFailed, "configuring the capture adapter failed: %v", err)
	}
	nt.ForceMTU(mtu)
	t.direct = winnet.InterfaceDialer{Index: t.physIndex.Load}
	t.engine, err = split.Start(split.Options{
		Device:     nt,
		MTU:        mtu,
		DNSAddr:    CaptureDNS,
		VPN:        vpn.dialer,
		Direct:     t.direct,
		PingVPN:    vpn.pinger,
		PingDirect: winnet.InterfacePinger{Index: t.physIndex.Load},
		Owner:      split.NewWindowsOwner(),
		Rules:      t.rulesFor(req),
		DNS:        split.DNSConfig{VPN: vpn.dns, Direct: t.physDNS.Servers, NoIPv6: true},
		Logf:       t.logf,
	})
	if err != nil {
		return tunnel.Errorf(tunnel.CodeTunnelFailed, "starting the split engine failed: %v", err)
	}
	t.diag = startDiag(t.logf, func(ctx context.Context, logf func(string, ...any)) { t.report(ctx, logf, vpn.dialer) })
	return nil
}

func (t *SplitTunnel) teardown() {
	t.diag.stop()
	if t.engine != nil {
		t.engine.Close()
	}
	if t.watch != nil {
		t.watch.Close()
	}
	firewall.Disable()
	if t.capture != nil {
		winnet.Flush(t.luid)
		t.capture.Close()
	}
	if t.engine != nil {
		t.engine.Wait()
	}
	if t.vpn != nil {
		t.vpn.Close()
	}
}

// SetRules updates the routing of new flows without reconnecting.
func (t *SplitTunnel) SetRules(req *tunnel.Request) { t.engine.SetRules(t.rulesFor(req)) }

func (t *SplitTunnel) rulesFor(req *tunnel.Request) *split.Rules {
	r := RulesFor(req)
	r.Reach = t.reach
	return r
}

// Snapshot implements tunnel.Conn.
func (t *SplitTunnel) Snapshot() tunnel.Snapshot {
	s := t.vpn.Snapshot()
	s.Apps = t.engine.Apps()
	s.Detail = "split"
	// No limit on what the VPN reaches: only the rules let traffic past it.
	s.Full = t.reach == nil || t.reach() == nil
	return s
}

// Done implements tunnel.Conn.
func (t *SplitTunnel) Done() <-chan struct{} { return t.vpn.Done() }

// Err implements tunnel.Conn.
func (t *SplitTunnel) Err() error { return t.vpn.Err() }

// Refresh implements tunnel.Conn.
func (t *SplitTunnel) Refresh() error { return t.vpn.Refresh() }

// DialContext dials through the VPN.
func (t *SplitTunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if t.vpnDialer != nil {
		// OpenVPN: the system's routes lead to the capture adapter, which
		// sends the service's own connections directly.
		return t.dialVPN(ctx, network, addr)
	}
	return t.vpn.DialContext(ctx, network, addr)
}

// dialVPN resolves addr with the VPN's DNS and dials it through the VPN.
func (t *SplitTunnel) dialVPN(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return t.vpnDialer.DialContext(ctx, network, addr)
	}
	ips, err := t.engine.LookupVPN(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		var c net.Conn
		if c, err = t.vpnDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port)); err == nil {
			return c, nil
		}
	}
	return nil, err
}

// Net exposes the VPN network stack (used by game and quality probes);
// nil over OpenVPN.
func (t *SplitTunnel) Net() *netstack.Net { return t.vpnNet }

// TunnelAddr is the VPN address over OpenVPN (probes sourced from it use
// the VPN adapter).
func (t *SplitTunnel) TunnelAddr() netip.Addr {
	if a, ok := t.vpn.(interface{ TunnelAddr() netip.Addr }); ok {
		return a.TunnelAddr()
	}
	return netip.Addr{}
}

// Close implements tunnel.Conn.
func (t *SplitTunnel) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	t.mu.Unlock()
	t.teardown()
	return nil
}

var _ tunnel.Conn = (*SplitTunnel)(nil)
