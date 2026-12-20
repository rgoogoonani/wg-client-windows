//go:build windows

package awg

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/rgoogoonani/wg-client-windows/internal/firewall"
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
	vpn     tunnel.Conn
	vpnNet  *netstack.Net // AmneziaWG only
	repin   func(idx uint32)
	capture tun.Device
	luid    winipcfg.LUID
	luidA   atomic.Uint64 // luid for the route watcher goroutine
	engine  *split.Engine
	direct  split.Dialer
	diag    *diag
	watch   *winnet.DefaultRouteWatcher
	logf    func(string, ...any)

	physIndex atomic.Uint32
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
	r := &split.Rules{Mode: s.Mode, Apps: s.Apps, IranDomains: s.BypassIranDomains, SelfPID: selfPID}
	if s.BypassIranIPs {
		r.Iran = split.Iran()
	}
	return r
}

// NeedsSplit reports whether a request needs the split engine (per-app
// rules or Iranian ranges sent directly).
func NeedsSplit(req *tunnel.Request) bool { return req.NeedsSplitEngine() }

// physicalDNS returns the physical network's resolvers (used for bypassed
// domains), read before the capture adapter takes over.
func physicalDNS() []netip.AddrPort {
	var directDNS []netip.AddrPort
	if _, luid, err := winnet.DefaultInterface(windows.AF_INET); err == nil {
		if servers, err := luid.DNS(); err == nil {
			for _, a := range servers {
				if a.Is4() && !a.IsUnspecified() {
					directDNS = append(directDNS, netip.AddrPortFrom(a, 53))
				}
			}
		}
	}
	return directDNS
}

// StartSplitTunnel brings up the per-application AmneziaWG tunnel.
func StartSplitTunnel(ctx context.Context, req *tunnel.Request) (*SplitTunnel, error) {
	cfg := req.Parsed.WG
	eff := Derive(cfg, req.Settings)
	logf := req.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	t := &SplitTunnel{logf: logf}
	ok := false
	defer func() {
		if !ok {
			t.teardown()
		}
	}()
	directDNS := physicalDNS()

	var bindErr error
	vpn, err := NewNetTunnel(ctx, cfg, NetTunnelOptions{Logf: logf, AfterUp: func(b conn.Bind) {
		binder, _ := b.(conn.BindSocketToInterface)
		if binder == nil {
			return
		}
		rebind := func() {
			idx, _, err := winnet.DefaultInterface(windows.AF_INET, winipcfg.LUID(t.luidA.Load()))
			if err != nil || idx == 0 {
				return
			}
			t.physIndex.Store(idx)
			if err := binder.BindSocketToInterface4(idx, false); err != nil {
				logf("binding the VPN socket to interface %d failed: %v", idx, err)
			}
		}
		rebind()
		t.watch, bindErr = winnet.WatchDefaultRoute(rebind)
	}})
	if err != nil {
		return nil, err
	}
	t.vpn, t.vpnNet = vpn, vpn.Net()
	t.repin = func(idx uint32) {
		if b, ok := vpn.Bind().(conn.BindSocketToInterface); ok {
			_ = b.BindSocketToInterface4(idx, false)
		}
	}
	if bindErr != nil {
		return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "watching routes failed: %v", bindErr)
	}
	var vpnDNS []netip.AddrPort
	for _, a := range eff.DNS {
		vpnDNS = append(vpnDNS, netip.AddrPortFrom(a, 53))
	}
	if err := t.startCapture(req, vpn.Net(), vpnDNS, directDNS, eff.MTU); err != nil {
		return nil, err
	}
	ok = true
	logf("split tunnel %q is up (mode %s, iran bypass ips=%v domains=%v)", req.Name, req.Settings.Split.Mode, req.Settings.Split.BypassIranIPs, req.Settings.Split.BypassIranDomains)
	return t, nil
}

// StartSplitWith runs the split engine in front of an already started VPN
// connection (OpenVPN): vpnDialer reaches the internet through it.
func StartSplitWith(req *tunnel.Request, vpn tunnel.Conn, vpnDialer split.Dialer, vpnDNS []netip.Addr, mtu int) (*SplitTunnel, error) {
	logf := req.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	t := &SplitTunnel{logf: logf, vpn: vpn}
	var dns []netip.AddrPort
	for _, a := range vpnDNS {
		dns = append(dns, netip.AddrPortFrom(a, 53))
	}
	physIdx, _, _ := winnet.DefaultInterface(windows.AF_INET)
	t.physIndex.Store(physIdx)
	var err error
	t.watch, err = winnet.WatchDefaultRoute(func() {
		if idx, _, err := winnet.DefaultInterface(windows.AF_INET, winipcfg.LUID(t.luidA.Load())); err == nil && idx != 0 {
			t.physIndex.Store(idx)
		}
	})
	if err != nil {
		t.vpn = nil // the caller still owns it
		t.teardown()
		return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "watching routes failed: %v", err)
	}
	if err := t.startCapture(req, vpnDialer, dns, physicalDNS(), mtu); err != nil {
		t.vpn = nil
		t.teardown()
		return nil, err
	}
	logf("split tunnel %q is up over OpenVPN (mode %s)", req.Name, req.Settings.Split.Mode)
	return t, nil
}

// startCapture creates the capture adapter and starts the split engine.
func (t *SplitTunnel) startCapture(req *tunnel.Request, vpnDialer split.Dialer, vpnDNS, directDNS []netip.AddrPort, mtu int) error {
	logf := t.logf
	nt, err := createWintun(AdapterName, mtu)
	if err != nil {
		return err
	}
	t.capture = nt
	t.luid = winipcfg.LUID(nt.LUID())
	t.luidA.Store(uint64(t.luid))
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
	// Re-pin now that the capture adapter exists (it must be excluded).
	if idx, _, err := winnet.DefaultInterface(windows.AF_INET, t.luid); err == nil && idx != 0 {
		t.physIndex.Store(idx)
		if t.repin != nil {
			t.repin(idx)
		}
	}

	t.direct = winnet.InterfaceDialer{Index: t.physIndex.Load}
	t.engine, err = split.Start(split.Options{
		Device:  nt,
		MTU:     mtu,
		DNSAddr: CaptureDNS,
		VPN:     vpnDialer,
		Direct:  t.direct,
		Owner:   split.NewWindowsOwner(),
		Rules:   RulesFor(req),
		DNS:     split.DNSConfig{VPN: vpnDNS, Direct: directDNS},
		Logf:    logf,
	})
	if err != nil {
		return tunnel.Errorf(tunnel.CodeTunnelFailed, "starting the split engine failed: %v", err)
	}
	t.diag = startDiag(logf, func(ctx context.Context, logf func(string, ...any)) { t.report(ctx, logf, vpnDialer) })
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
func (t *SplitTunnel) SetRules(req *tunnel.Request) { t.engine.SetRules(RulesFor(req)) }

// Snapshot implements tunnel.Conn.
func (t *SplitTunnel) Snapshot() tunnel.Snapshot {
	s := t.vpn.Snapshot()
	s.Apps = t.engine.Apps()
	s.Detail = "split"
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
	return t.vpn.DialContext(ctx, network, addr)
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
