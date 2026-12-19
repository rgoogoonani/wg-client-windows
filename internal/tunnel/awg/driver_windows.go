//go:build windows

package awg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/firewall"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
	"github.com/rgoogoonani/wg-client-windows/internal/winnet"
)

// AdapterName is the name of the network adapter shown in Windows.
var AdapterName = "WG Client"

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

	mu       sync.Mutex
	resolved map[int]netip.AddrPort
	done     chan struct{}
	err      error
	closed   bool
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

	t.bind = conn.NewDefaultBind()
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
	} else {
		err = b.BindSocketToInterface6(idx, blackhole)
	}
	if err != nil {
		t.logf("binding socket to interface %d failed: %v", idx, err)
	}
}

func (t *FullTunnel) teardown() {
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
	snap := tunnel.Snapshot{Rx: st.Rx, Tx: st.Tx, LastHandshake: st.LastHandshake}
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

// physicalDialer returns a dialer whose sockets bypass the tunnel.
func (t *FullTunnel) physicalDialer() *net.Dialer {
	return &net.Dialer{Timeout: 5 * time.Second, Control: func(network, address string, c syscall.RawConn) error {
		return BindToDefaultInterface(network, c, t.luid)
	}}
}

// Refresh re-resolves server names (over the physical network) and updates
// endpoints that changed.
func (t *FullTunnel) Refresh() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 6 * time.Second, Transport: &http.Transport{DialContext: t.physicalDialer().DialContext}}
	resolved := map[int]netip.AddrPort{}
	for i, p := range t.cfg.Peers {
		if p.Endpoint.IsEmpty() {
			continue
		}
		a, err := ResolveVia(ctx, p.Endpoint.Host, client)
		if err != nil {
			return err
		}
		resolved[i] = netip.AddrPortFrom(a, p.Endpoint.Port)
	}
	t.mu.Lock()
	changed := endpointsChanged(t.resolved, resolved)
	t.resolved = resolved
	t.mu.Unlock()
	if !changed {
		return nil
	}
	t.logf("server address changed, updating endpoints")
	return t.dev.IpcSet(endpointUAPI(t.cfg, resolved))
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

// BindToDefaultInterface sets IP_UNICAST_IF on a socket so it uses the best
// physical interface instead of our tunnels.
func BindToDefaultInterface(network string, c syscall.RawConn, exclude ...winipcfg.LUID) error {
	family := winipcfg.AddressFamily(windows.AF_INET)
	if len(network) > 0 && network[len(network)-1] == '6' {
		family = windows.AF_INET6
	}
	idx, _, err := winnet.DefaultInterface(family, exclude...)
	if err != nil || idx == 0 {
		return fmt.Errorf("no physical network available")
	}
	var serr error
	err = c.Control(func(fd uintptr) {
		serr = SetUnicastInterface(windows.Handle(fd), family, idx)
	})
	if err != nil {
		return err
	}
	return serr
}

const (
	ipUnicastIf   = 31 // IP_UNICAST_IF
	ipv6UnicastIf = 31 // IPV6_UNICAST_IF
)

// SetUnicastInterface binds a socket to an interface index.
func SetUnicastInterface(s windows.Handle, family winipcfg.AddressFamily, index uint32) error {
	if family == windows.AF_INET {
		// IP_UNICAST_IF takes the index in network byte order.
		be := (index&0xff)<<24 | (index&0xff00)<<8 | (index&0xff0000)>>8 | index>>24
		return windows.SetsockoptInt(s, windows.IPPROTO_IP, ipUnicastIf, int(be))
	}
	return windows.SetsockoptInt(s, windows.IPPROTO_IPV6, ipv6UnicastIf, int(index))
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

// OwnAdapterLUID returns the LUID of this app's adapter (0 when absent).
func OwnAdapterLUID() winipcfg.LUID {
	luid, err := winipcfg.LUIDFromGUID(winnet.GUIDFor(AdapterName))
	if err != nil {
		return 0
	}
	return luid
}

// PinToPhysical keeps a bind's sockets on the physical network (used by
// temporary test tunnels while the main tunnel owns the default route).
func PinToPhysical(b conn.Bind) {
	binder, ok := b.(conn.BindSocketToInterface)
	if !ok {
		return
	}
	if idx, _, err := winnet.DefaultInterface(windows.AF_INET, OwnAdapterLUID()); err == nil && idx != 0 {
		_ = binder.BindSocketToInterface4(idx, false)
	}
	if idx, _, err := winnet.DefaultInterface(windows.AF_INET6, OwnAdapterLUID()); err == nil && idx != 0 {
		_ = binder.BindSocketToInterface6(idx, false)
	}
}
