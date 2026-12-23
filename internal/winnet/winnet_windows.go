//go:build windows

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2021 WireGuard LLC. All Rights Reserved.
 * Copyright (C) 2026 Green Ping Client authors.
 *
 * Adapted from wireguard-windows / amneziawg-windows tunnel helpers.
 */

// Package winnet configures Windows network interfaces: addresses, routes,
// DNS and MTU, and tracks the physical default route.
package winnet

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Route is a route added on the tunnel interface.
type Route struct {
	Dst    netip.Prefix
	Metric uint32
}

// Spec describes how a tunnel interface is configured.
type Spec struct {
	Addresses []netip.Prefix
	Routes    []Route
	DNS       []netip.Addr
	DNSSearch []string
	MTU       int
	// LowestMetric gives the interface metric 0 so its DNS servers and
	// routes win over the physical network.
	LowestMetric bool
}

func familyOf(a netip.Addr) winipcfg.AddressFamily {
	if a.Is4() {
		return windows.AF_INET
	}
	return windows.AF_INET6
}

// cleanupStaleAddresses removes our addresses from disconnected interfaces
// (left over after a crash) so that they can be assigned again.
func cleanupStaleAddresses(family winipcfg.AddressFamily, addrs []netip.Prefix) {
	if len(addrs) == 0 {
		return
	}
	want := map[netip.Prefix]bool{}
	for _, a := range addrs {
		want[a] = true
	}
	ifaces, err := winipcfg.GetAdaptersAddresses(family, winipcfg.GAAFlagDefault)
	if err != nil {
		return
	}
	for _, iface := range ifaces {
		if iface.OperStatus == winipcfg.IfOperStatusUp {
			continue
		}
		for a := iface.FirstUnicastAddress; a != nil; a = a.Next {
			ip, ok := netip.AddrFromSlice(a.Address.IP())
			if !ok {
				continue
			}
			p := netip.PrefixFrom(ip.Unmap(), int(a.OnLinkPrefixLength))
			if want[p] {
				_ = iface.LUID.DeleteIPAddress(p)
			}
		}
	}
}

// Configure applies spec to one address family of the interface, in the
// order wireguard-windows uses: routes, then addresses (so the routes
// Windows adds for the addresses themselves stay), then the interface
// settings (no duplicate address detection, metric, MTU), then DNS.
func Configure(family winipcfg.AddressFamily, luid winipcfg.LUID, spec *Spec) error {
	var addrs []netip.Prefix
	for _, a := range spec.Addresses {
		if familyOf(a.Addr()) == family {
			addrs = append(addrs, a)
		}
	}

	seen := map[netip.Prefix]bool{}
	var routes []*winipcfg.RouteData
	if len(addrs) > 0 {
		sorted := append([]Route(nil), spec.Routes...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].Dst.String() < sorted[j].Dst.String() })
		for _, r := range sorted {
			if familyOf(r.Dst.Addr()) != family || seen[r.Dst.Masked()] {
				continue
			}
			seen[r.Dst.Masked()] = true
			nh := netip.IPv4Unspecified()
			if family == windows.AF_INET6 {
				nh = netip.IPv6Unspecified()
			}
			routes = append(routes, &winipcfg.RouteData{Destination: r.Dst.Masked(), NextHop: nh, Metric: r.Metric})
		}
	}
	if err := setRoutes(luid, family, routes); err != nil {
		return err
	}

	err := luid.SetIPAddressesForFamily(family, addrs)
	if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		cleanupStaleAddresses(family, addrs)
		err = luid.SetIPAddressesForFamily(family, addrs)
	}
	if err != nil {
		return fmt.Errorf("setting addresses: %w", err)
	}

	ipif, err := luid.IPInterface(family)
	if err != nil {
		return fmt.Errorf("reading the interface: %w", err)
	}
	ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	ipif.DadTransmits = 0
	ipif.ManagedAddressConfigurationSupported = false
	ipif.OtherStatefulConfigurationSupported = false
	if spec.MTU > 0 {
		ipif.NLMTU = uint32(spec.MTU)
	}
	if spec.LowestMetric {
		ipif.UseAutomaticMetric = false
		ipif.Metric = 0
	}
	if err := ipif.Set(); err != nil {
		return fmt.Errorf("setting the interface metric and MTU: %w", err)
	}
	waitAddresses(luid, family, len(addrs), 3*time.Second)

	var dns []netip.Addr
	for _, d := range spec.DNS {
		if familyOf(d) == family {
			dns = append(dns, d)
		}
	}
	if err := luid.SetDNS(family, dns, spec.DNSSearch); err != nil {
		return fmt.Errorf("setting DNS: %w", err)
	}
	FlushDNSCache()
	return nil
}

// waitAddresses waits until Windows accepts the interface's addresses
// (an address still being checked cannot send or receive yet).
func waitAddresses(luid winipcfg.LUID, family winipcfg.AddressFamily, want int, timeout time.Duration) {
	if want == 0 {
		return
	}
	deadline := time.Now().Add(timeout)
	for {
		ready := 0
		if rows, err := winipcfg.GetUnicastIPAddressTable(family); err == nil {
			for i := range rows {
				if rows[i].InterfaceLUID == luid && rows[i].DadState == winipcfg.DadStatePreferred {
					ready++
				}
			}
		}
		if ready >= want || time.Now().After(deadline) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

var procDnsFlushResolverCache = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

// FlushDNSCache empties Windows' DNS cache (ipconfig /flushdns), so names
// looked up before the tunnel changed (including answers the network's
// own DNS forged or refused) are asked again through the new path.
func FlushDNSCache() {
	if procDnsFlushResolverCache.Find() == nil {
		procDnsFlushResolverCache.Call()
	}
}

// setRoutes replaces the interface's routes of one family. Unlike
// winipcfg's SetRoutesForFamily it tolerates routes that Windows removes
// or adds by itself meanwhile (right after an address was assigned), and
// retries while a new interface is not ready for routes yet.
func setRoutes(luid winipcfg.LUID, family winipcfg.AddressFamily, routes []*winipcfg.RouteData) error {
	rows, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return fmt.Errorf("reading routes: %w", err)
	}
	for i := range rows {
		if rows[i].InterfaceLUID != luid {
			continue
		}
		if err := rows[i].Delete(); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
			return fmt.Errorf("removing route %s: %w", rows[i].DestinationPrefix.Prefix(), err)
		}
	}
	for _, r := range routes {
		deadline := time.Now().Add(3 * time.Second)
		for {
			err := luid.AddRoute(r.Destination, r.NextHop, r.Metric)
			if err == nil || errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
				break
			}
			if !errors.Is(err, windows.ERROR_NOT_FOUND) || time.Now().After(deadline) {
				return fmt.Errorf("adding route %s: %w", r.Destination, err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	return nil
}

// Flush removes everything we configured from an interface.
func Flush(luid winipcfg.LUID) {
	for _, f := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		_ = luid.FlushRoutes(f)
		_ = luid.FlushIPAddresses(f)
		_ = luid.FlushDNS(f)
	}
	FlushDNSCache()
}

// DefaultInterface returns the interface with the best default route,
// ignoring this app's adapters and the given LUIDs. Index 0 means none.
func DefaultInterface(family winipcfg.AddressFamily, exclude ...winipcfg.LUID) (uint32, winipcfg.LUID, error) {
	r, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return 0, 0, err
	}
	skip := map[winipcfg.LUID]bool{}
	for _, l := range exclude {
		skip[l] = true
	}
	lowest := ^uint32(0)
	var index uint32
	var luid winipcfg.LUID
	for i := range r {
		if r[i].DestinationPrefix.PrefixLength != 0 || skip[r[i].InterfaceLUID] {
			continue
		}
		if !physicalRoute(&r[i]) {
			continue
		}
		iface, err := r[i].InterfaceLUID.IPInterface(family)
		if err != nil {
			continue
		}
		if r[i].Metric+iface.Metric < lowest {
			lowest = r[i].Metric + iface.Metric
			index = r[i].InterfaceIndex
			luid = r[i].InterfaceLUID
		}
	}
	return index, luid, nil
}

// DefaultRouteWatcher calls onChange (debounced) whenever the default route
// or interface parameters change, and once immediately.
type DefaultRouteWatcher struct {
	cbs   []winipcfg.ChangeCallback
	mu    sync.Mutex
	timer *time.Timer
	first time.Time
	fn    func()
}

// WatchDefaultRoute starts a watcher.
func WatchDefaultRoute(onChange func()) (*DefaultRouteWatcher, error) {
	w := &DefaultRouteWatcher{fn: onChange}
	w.timer = time.AfterFunc(time.Hour, w.fire)
	w.timer.Stop()
	bump := func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.timer.Reset(150 * time.Millisecond)
		if w.first.IsZero() {
			w.first = time.Now()
		} else if time.Since(w.first) > 2*time.Second {
			w.first = time.Time{}
			w.timer.Stop()
			go w.fn()
		}
	}
	cbr, err := winipcfg.RegisterRouteChangeCallback(func(_ winipcfg.MibNotificationType, route *winipcfg.MibIPforwardRow2) {
		if route != nil && route.DestinationPrefix.PrefixLength == 0 {
			bump()
		}
	})
	if err != nil {
		return nil, err
	}
	cbi, err := winipcfg.RegisterInterfaceChangeCallback(func(t winipcfg.MibNotificationType, _ *winipcfg.MibIPInterfaceRow) {
		if t == winipcfg.MibParameterNotification {
			bump()
		}
	})
	if err != nil {
		cbr.Unregister()
		return nil, err
	}
	w.cbs = []winipcfg.ChangeCallback{cbr, cbi}
	onChange()
	return w, nil
}

func (w *DefaultRouteWatcher) fire() {
	w.mu.Lock()
	w.first = time.Time{}
	w.mu.Unlock()
	w.fn()
}

// Close stops the watcher.
func (w *DefaultRouteWatcher) Close() {
	for _, cb := range w.cbs {
		_ = cb.Unregister()
	}
	w.timer.Stop()
}

// InterfaceReady waits until Windows has created the IP interface of luid
// for both families (or the timeout passes).
func InterfaceReady(luid winipcfg.LUID, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		_, e4 := luid.IPInterface(windows.AF_INET)
		_, e6 := luid.IPInterface(windows.AF_INET6)
		if e4 == nil && e6 == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// GUIDFor derives a stable adapter GUID from a name so Windows keeps
// treating the adapter as the same network across connections (no repeated
// "new network" prompts).
func GUIDFor(name string) *windows.GUID {
	h := sha256.Sum256([]byte("wg-client adapter v1|" + name))
	g := &windows.GUID{
		Data1: uint32(h[0])<<24 | uint32(h[1])<<16 | uint32(h[2])<<8 | uint32(h[3]),
		Data2: uint16(h[4])<<8 | uint16(h[5]),
		Data3: (uint16(h[6])<<8|uint16(h[7]))&0x0fff | 0x4000,
	}
	copy(g.Data4[:], h[8:16])
	g.Data4[0] = g.Data4[0]&0x3f | 0x80
	return g
}

// DefaultGateway4 returns the physical network's IPv4 default gateway with
// the lowest metric, the local address on that interface and its index.
// Routes without a next hop are used only when there is no other (a modem
// dialled from this computer, PPPoE or mobile); gw is then 0.0.0.0.
func DefaultGateway4() (gw, local netip.Addr, index uint32, err error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return gw, local, 0, err
	}
	lowest := ^uint64(0)
	var luid winipcfg.LUID
	for i := range rows {
		r := &rows[i]
		if r.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		nh := r.NextHop.Addr()
		if !nh.IsValid() || !physicalRoute(r) {
			continue
		}
		iface, err := r.InterfaceLUID.IPInterface(windows.AF_INET)
		if err != nil {
			continue
		}
		m := uint64(r.Metric + iface.Metric)
		if nh.IsUnspecified() {
			m += 1 << 32
		}
		if m < lowest {
			lowest, gw, index, luid = m, nh, r.InterfaceIndex, r.InterfaceLUID
		}
	}
	if !gw.IsValid() {
		return gw, local, 0, errors.New("no default gateway")
	}
	addrs, err := winipcfg.GetUnicastIPAddressTable(windows.AF_INET)
	if err == nil {
		for i := range addrs {
			if addrs[i].InterfaceLUID == luid {
				local = addrs[i].Address.Addr()
				break
			}
		}
	}
	return gw, local, index, nil
}

// HasOwnRoute4 reports whether a physical network has a route to dst that is
// more specific than the default gateway: dst is in the local network, for
// example. Routes to exactly dst do not count, programs like OpenVPN add
// those.
func HasOwnRoute4(dst netip.Addr) bool {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return false
	}
	for i := range rows {
		r := &rows[i]
		if b := r.DestinationPrefix.PrefixLength; b > 0 && b < 32 && r.DestinationPrefix.Prefix().Contains(dst) && physicalRoute(r) {
			return true
		}
	}
	return false
}
