package awg

import (
	"net/netip"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
)

// FallbackDNS is used when a full tunnel config has no DNS servers, so DNS
// queries never leak to the local network's resolver.
var FallbackDNS = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.0.0.1")}

// Effective holds the values derived from a config and the user settings.
type Effective struct {
	DNS       []netip.Addr
	DNSSearch []string
	MTU       int
	FullV4    bool
	FullV6    bool
	HasV6Addr bool
	// Reach lists what the tunnel carries when it does not carry all IPv4.
	Reach []netip.Prefix
}

// ReachableDNS returns the DNS servers the tunnel can carry.
func (e Effective) ReachableDNS() []netip.AddrPort {
	out := []netip.AddrPort{}
	for _, a := range e.DNS {
		if !a.Is4() {
			continue
		}
		ok := e.FullV4
		for _, p := range e.Reach {
			ok = ok || p.Contains(a)
		}
		if ok {
			out = append(out, netip.AddrPortFrom(a, 53))
		}
	}
	return out
}

// Derive combines a config with user settings.
func Derive(cfg *config.WGConfig, s store.Settings) Effective {
	e := Effective{DNS: cfg.Interface.DNS, DNSSearch: cfg.Interface.DNSSearch, MTU: cfg.EffectiveMTU()}
	e.FullV4, e.FullV6 = cfg.HasDefaultRoute()
	for _, a := range cfg.Interface.Addresses {
		if a.Addr().Is6() {
			e.HasV6Addr = true
		}
	}
	if !e.FullV4 {
		for _, p := range cfg.Peers {
			for _, a := range p.AllowedIPs {
				if a.Addr().Is4() {
					e.Reach = append(e.Reach, a.Masked())
				}
			}
		}
	}
	if custom := s.DNSServers(); len(custom) > 0 {
		e.DNS = custom
	}
	if len(e.DNS) == 0 && (e.FullV4 || e.FullV6) {
		e.DNS = FallbackDNS
	}
	if s.MTUOverride >= 576 {
		e.MTU = s.MTUOverride
	}
	return e
}
