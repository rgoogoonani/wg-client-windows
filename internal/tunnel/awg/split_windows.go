//go:build windows

package awg

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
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
// route and the split engine sends each flow through the user space
// AmneziaWG tunnel or directly over the physical network.
type SplitTunnel struct {
	vpn     *NetTunnel
	capture tun.Device
	luid    winipcfg.LUID
	luidA   atomic.Uint64 // luid for the route watcher goroutine
	engine  *split.Engine
	watch   *winnet.DefaultRouteWatcher
	logf    func(string, ...any)

	physIndex atomic.Uint32
	mu        sync.Mutex
	closed    bool
}

// RulesFor converts settings into split rules.
func RulesFor(req *tunnel.Request) *split.Rules {
	s := req.Settings.Split
	r := &split.Rules{Mode: s.Mode, Apps: s.Apps, IranDomains: s.BypassIranDomains, SelfPID: uint32(os.Getpid())}
	if s.BypassIranIPs {
		r.Iran = split.Iran()
	}
	return r
}

// NeedsSplit reports whether a request needs the split engine (per-app
// rules or Iranian ranges sent directly).
func NeedsSplit(req *tunnel.Request) bool {
	return req.SplitEnabled() || req.Settings.Split.BypassIranIPs
}

// physicalDialer dials over the physical interface, bypassing the capture
// adapter.
type physicalDialer struct{ t *SplitTunnel }

func (d physicalDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	idx := d.t.physIndex.Load()
	nd := net.Dialer{Control: func(nw, address string, c syscall.RawConn) error {
		if idx == 0 {
			return errors.New("no physical network")
		}
		var serr error
		err := c.Control(func(fd uintptr) {
			fam := winipcfg.AddressFamily(windows.AF_INET)
			if nw == "tcp6" || nw == "udp6" {
				fam = windows.AF_INET6
			}
			serr = SetUnicastInterface(windows.Handle(fd), fam, idx)
		})
		if err != nil {
			return err
		}
		return serr
	}}
	// The capture adapter carries no IPv6; prefer IPv4 for direct flows.
	switch network {
	case "tcp":
		network = "tcp4"
	case "udp":
		network = "udp4"
	}
	return nd.DialContext(ctx, network, addr)
}

// StartSplitTunnel brings up the per-application tunnel.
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

	// Remember the physical network's resolvers for bypassed domains.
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
	t.vpn = vpn
	if bindErr != nil {
		return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "watching routes failed: %v", bindErr)
	}

	nt, err := createWintun(AdapterName, eff.MTU)
	if err != nil {
		return nil, err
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
		return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "enabling firewall rules failed: %v", err)
	}
	winnet.InterfaceReady(t.luid, 5*time.Second)
	spec := &winnet.Spec{
		Addresses:    []netip.Prefix{CapturePrefix},
		Routes:       []winnet.Route{{Dst: netip.MustParsePrefix("0.0.0.0/1")}, {Dst: netip.MustParsePrefix("128.0.0.0/1")}},
		DNS:          []netip.Addr{CaptureDNS},
		MTU:          eff.MTU,
		LowestMetric: true,
	}
	if err := winnet.Configure(windows.AF_INET, t.luid, spec); err != nil {
		return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "configuring the capture adapter failed: %v", err)
	}
	nt.ForceMTU(eff.MTU)
	// Re-pin now that the capture adapter exists (it must be excluded).
	if idx, _, err := winnet.DefaultInterface(windows.AF_INET, t.luid); err == nil && idx != 0 {
		t.physIndex.Store(idx)
		if b, ok := vpn.Bind().(conn.BindSocketToInterface); ok {
			_ = b.BindSocketToInterface4(idx, false)
		}
	}

	var vpnDNS []netip.AddrPort
	for _, a := range eff.DNS {
		vpnDNS = append(vpnDNS, netip.AddrPortFrom(a, 53))
	}
	t.engine, err = split.Start(split.Options{
		Device:  nt,
		MTU:     eff.MTU,
		DNSAddr: CaptureDNS,
		VPN:     vpn.Net(),
		Direct:  physicalDialer{t},
		Owner:   split.NewWindowsOwner(),
		Rules:   RulesFor(req),
		DNS:     split.DNSConfig{VPN: vpnDNS, Direct: directDNS},
		Logf:    logf,
	})
	if err != nil {
		return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "starting the split engine failed: %v", err)
	}
	ok = true
	logf("split tunnel %q is up (mode %s, iran bypass ips=%v domains=%v)", req.Name, req.Settings.Split.Mode, req.Settings.Split.BypassIranIPs, req.Settings.Split.BypassIranDomains)
	return t, nil
}

func (t *SplitTunnel) teardown() {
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

// Net exposes the VPN network stack (used by game and quality probes).
func (t *SplitTunnel) Net() *netstack.Net { return t.vpn.Net() }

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
