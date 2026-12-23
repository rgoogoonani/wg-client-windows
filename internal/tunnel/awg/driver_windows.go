//go:build windows

package awg

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/firewall"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
	"github.com/rgoogoonani/wg-client-windows/internal/udpbind"
	"github.com/rgoogoonani/wg-client-windows/internal/winnet"
)

// AdapterName is the name of the network adapter shown in Windows.
var AdapterName = "Green Ping Client"

// FullTunnel is a kernel-visible tunnel: a Wintun adapter with routes, DNS
// and firewall rules, carrying AmneziaWG through amneziawg-go.
type FullTunnel struct {
	cfg  *config.WGConfig
	eff  Effective
	dev  *device.Device
	tun  *tun.NativeTun
	luid winipcfg.LUID
	bind conn.Bind
	logf func(string, ...any)

	watch4, watch6 *winnet.DefaultRouteWatcher
	boundIdx       atomic.Uint32 // physical interface of the encrypted IPv4 socket
	diag           *diag

	refresh  sync.Mutex // held while refreshing; guards resolved
	resolved map[int]netip.AddrPort

	mu     sync.Mutex
	done   chan struct{}
	err    error
	closed bool
}

func createWintun(name string, mtu int) (*tun.NativeTun, error) {
	var lastErr error
	for i := 0; i < 5; i++ {
		if i > 0 {
			time.Sleep(time.Second)
		}
		t, err := tun.CreateTUNWithRequestedGUID(name, winnet.GUIDFor(name), mtu)
		if err == nil {
			return t.(*tun.NativeTun), nil
		}
		lastErr = err
		// Right after boot the driver may not be ready yet; otherwise fail fast.
		if windows.DurationSinceBoot() > 4*time.Minute {
			break
		}
	}
	return nil, tunnel.Errorf(tunnel.CodeDriverMissing, "creating the network adapter failed: %v", lastErr)
}

// StartFullTunnel brings up a full (system wide) AmneziaWG tunnel.
func StartFullTunnel(ctx context.Context, req *tunnel.Request) (*FullTunnel, error) {
	cfg := req.Parsed.WG
	eff := Derive(cfg, req.Settings)
	logf := req.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	resolved, err := ResolvePeers(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	nt, err := createWintun(AdapterName, eff.MTU)
	if err != nil {
		return nil, err
	}
	t := &FullTunnel{cfg: cfg, eff: eff, tun: nt, luid: winipcfg.LUID(nt.LUID()), logf: logf, resolved: resolved, done: make(chan struct{})}
	ok := false
	defer func() {
		if !ok {
			t.teardown()
		}
	}()

	if eff.FullV4 || eff.FullV6 {
		fw := firewall.Options{
			TunLUIDs:    []uint64{uint64(t.luid)},
			BlockAll:    req.Settings.KillSwitch,
			AllowLAN:    req.Settings.AllowLAN,
			RestrictDNS: true,
			DNSServers:  eff.DNS,
			BlockIPv6:   req.Settings.BlockIPv6 && !eff.FullV6,
		}
		if err := firewall.Enable(fw); err != nil {
			return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "enabling firewall rules failed: %v", err)
		}
	}

	t.bind = udpbind.New()
	t.dev = device.NewDevice(nt, t.bind, NewLogger(logf, false))
	if err := t.dev.IpcSet(cfg.ToUAPI(resolved)); err != nil {
		return nil, tunnel.Fatalf(tunnel.CodeConfigInvalid, "the config was rejected: %v", err)
	}
	if err := t.dev.Up(); err != nil {
		return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "starting the tunnel failed: %v", err)
	}

	// Keep the encrypted UDP socket on the physical network, even though
	// the tunnel owns the default route.
	binder, _ := t.bind.(conn.BindSocketToInterface)
	if binder != nil {
		t.watch4, err = winnet.WatchDefaultRoute(func() { t.rebind(binder, windows.AF_INET) })
		if err != nil {
			return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "watching routes failed: %v", err)
		}
		t.watch6, _ = winnet.WatchDefaultRoute(func() { t.rebind(binder, windows.AF_INET6) })
	}

	winnet.InterfaceReady(t.luid, 5*time.Second)
	spec := &winnet.Spec{Addresses: cfg.Interface.Addresses, DNS: eff.DNS, DNSSearch: eff.DNSSearch, MTU: eff.MTU, LowestMetric: eff.FullV4 || eff.FullV6}
	for _, p := range cfg.Peers {
		for _, a := range p.AllowedIPs {
			spec.Routes = append(spec.Routes, winnet.Route{Dst: a})
		}
	}
	if err := winnet.Configure(windows.AF_INET, t.luid, spec); err != nil {
		return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "configuring IPv4 failed: %v", err)
	}
	if err := winnet.Configure(windows.AF_INET6, t.luid, spec); err != nil {
		if eff.HasV6Addr {
			return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "configuring IPv6 failed: %v", err)
		}
		logf("IPv6 configuration skipped: %v", err)
	}
	nt.ForceMTU(eff.MTU)

	go func() {
		<-t.dev.Wait()
		t.mu.Lock()
		if !t.closed && t.err == nil {
			t.err = errors.New("the tunnel device stopped")
		}
		t.mu.Unlock()
		close(t.done)
	}()
	ok = true
	logf("tunnel %q is up (%s, mtu %d, full=%v)", req.Name, cfg.Protocol(), eff.MTU, eff.FullV4)
	t.diag = startDiag(logf, t.report)
	return t, nil
}

func (t *FullTunnel) rebind(b conn.BindSocketToInterface, family winipcfg.AddressFamily) {
	idx, _, err := winnet.DefaultInterface(family, t.luid)
	if err != nil {
		return
	}
	blackhole := idx == 0 && (t.eff.FullV4 || t.eff.FullV6)
	if family == windows.AF_INET {
		err = b.BindSocketToInterface4(idx, blackhole)
		if err == nil && t.boundIdx.Swap(idx) != idx {
			t.logf("encrypted traffic leaves through interface #%d", idx)
		}
	} else {
		err = b.BindSocketToInterface6(idx, blackhole)
	}
	if err != nil {
		t.logf("binding socket to interface %d failed: %v", idx, err)
	}
}

func (t *FullTunnel) teardown() {
	t.diag.stop()
	if t.watch4 != nil {
		t.watch4.Close()
	}
	if t.watch6 != nil {
		t.watch6.Close()
	}
	firewall.Disable()
	if t.tun != nil {
		winnet.Flush(t.luid)
	}
	if t.dev != nil {
		t.dev.Close()
	} else if t.tun != nil {
		t.tun.Close()
	}
}

// Snapshot implements tunnel.Conn.
func (t *FullTunnel) Snapshot() tunnel.Snapshot {
	s, err := t.dev.IpcGet()
	if err != nil {
		return tunnel.Snapshot{}
	}
	st := ParseIpcGet(s)
	snap := tunnel.Snapshot{Rx: st.Rx, Tx: st.Tx, LastHandshake: st.LastHandshake, Full: t.eff.FullV4 || t.eff.FullV6}
	if len(t.cfg.Interface.Addresses) > 0 {
		snap.LocalIP = t.cfg.Interface.Addresses[0].Addr().String()
	}
	return snap
}

// Done implements tunnel.Conn.
func (t *FullTunnel) Done() <-chan struct{} { return t.done }

// Err implements tunnel.Conn.
func (t *FullTunnel) Err() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.err
}

// Refresh implements tunnel.Conn.
func (t *FullTunnel) Refresh() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	t.refresh.Lock()
	defer t.refresh.Unlock()
	resolved, err := refreshEndpoints(ctx, t.dev, t.cfg, t.resolved, func() {
		if b, ok := t.bind.(conn.BindSocketToInterface); ok {
			t.rebind(b, windows.AF_INET)
			t.rebind(b, windows.AF_INET6)
		}
	})
	t.resolved = resolved
	return err
}

// DialContext implements tunnel.Conn: routing sends it through the tunnel.
func (t *FullTunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// Close implements tunnel.Conn.
func (t *FullTunnel) Close() error {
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

var _ tunnel.Conn = (*FullTunnel)(nil)

// TunnelAddr returns the IPv4 address of the tunnel; probes sourced from it
// leave through the tunnel (strong host model).
func (t *FullTunnel) TunnelAddr() netip.Addr {
	for _, p := range t.cfg.Interface.Addresses {
		if p.Addr().Is4() {
			return p.Addr()
		}
	}
	return netip.Addr{}
}

// PinToPhysical keeps a bind's sockets on the physical network (used by
// temporary test tunnels while the main tunnel owns the default route).
func PinToPhysical(b conn.Bind) {
	binder, ok := b.(conn.BindSocketToInterface)
	if !ok {
		return
	}
	if idx, _, err := winnet.DefaultInterface(windows.AF_INET); err == nil && idx != 0 {
		_ = binder.BindSocketToInterface4(idx, false)
	}
	if idx, _, err := winnet.DefaultInterface(windows.AF_INET6); err == nil && idx != 0 {
		_ = binder.BindSocketToInterface6(idx, false)
	}
}
