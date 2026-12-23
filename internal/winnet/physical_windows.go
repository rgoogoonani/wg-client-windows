//go:build windows

package winnet

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/rgoogoonani/wg-client-windows/internal/app"
	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
)

// HelperRouteMetric marks default routes that exist only for sockets bound
// to a VPN adapter. They never count as a way to the internet.
const HelperRouteMetric = 9000

// physicalRoute reports whether a default route may belong to the physical
// network: not one of this app's adapters, and not a helper route.
func physicalRoute(r *winipcfg.MibIPforwardRow2) (ok bool) {
	if r.Metric >= HelperRouteMetric {
		return false
	}
	row, err := r.InterfaceLUID.Interface()
	if err != nil || row.OperStatus != winipcfg.IfOperStatusUp {
		return false
	}
	return !strings.HasPrefix(row.Alias(), app.Name)
}

// Physical reaches the network under any tunnel of this app.
var Physical = InterfaceDialer{Index: func() uint32 {
	idx, _, err := DefaultInterface(windows.AF_INET)
	if err != nil {
		return 0
	}
	return idx
}}

// PhysicalDNS remembers the DNS servers of the physical network for a
// short while: they are asked for on every bypassed lookup.
type PhysicalDNS struct {
	mu   sync.Mutex
	list []netip.AddrPort
	at   time.Time
}

const physicalDNSAge = 20 * time.Second

// Servers returns the network's current IPv4 resolvers.
func (p *PhysicalDNS) Servers() []netip.AddrPort {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.at.IsZero() && time.Since(p.at) < physicalDNSAge {
		return p.list
	}
	_, luid, err := DefaultInterface(windows.AF_INET)
	if err != nil || luid == 0 {
		return p.list // offline for a moment: keep what was known
	}
	servers, err := luid.DNS()
	if err != nil {
		return p.list
	}
	p.list = nil
	for _, a := range servers {
		if a = a.Unmap(); a.Is4() && !a.IsUnspecified() {
			p.list = append(p.list, netip.AddrPortFrom(a, 53))
		}
	}
	p.at = time.Now()
	return p.list
}

// Reset forgets the servers (the network changed).
func (p *PhysicalDNS) Reset() {
	p.mu.Lock()
	p.at = time.Time{}
	p.mu.Unlock()
}

// LocalAddr returns the IPv4 address this computer uses on an interface.
func LocalAddr(index uint32) (netip.Addr, error) {
	rows, err := winipcfg.GetUnicastIPAddressTable(windows.AF_INET)
	if err != nil {
		return netip.Addr{}, err
	}
	for i := range rows {
		if rows[i].InterfaceIndex == index && rows[i].DadState == winipcfg.DadStatePreferred {
			return rows[i].Address.Addr(), nil
		}
	}
	return netip.Addr{}, ErrNoInterface
}

// InterfacePinger sends echo requests through one interface.
type InterfacePinger struct {
	// Index returns the interface index to use (0: unavailable).
	Index func() uint32
}

// Ping implements the split engine's Pinger.
func (p InterfacePinger) Ping(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, error) {
	idx := p.Index()
	if idx == 0 {
		return 0, ErrNoInterface
	}
	// The source address selects the interface.
	src, err := LocalAddr(idx)
	if err != nil {
		return 0, err
	}
	if !ip.Is4() {
		return 0, errors.New("only IPv4 is carried")
	}
	return gameping.DirectProber{LocalAddr: src}.Ping(ctx, ip, timeout)
}
