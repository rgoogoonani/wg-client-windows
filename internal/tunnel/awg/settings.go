package awg

import (
	"net/netip"
	"strings"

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
}

// ParseDNSList parses user supplied DNS servers, skipping invalid entries.
func ParseDNSList(list []string) []netip.Addr {
	var out []netip.Addr
	for _, s := range list {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			out = append(out, a.Unmap())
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
	if s.UseCustomDNS {
		if custom := ParseDNSList(s.CustomDNS); len(custom) > 0 {
			e.DNS = custom
		}
	}
	if len(e.DNS) == 0 && (e.FullV4 || e.FullV6) {
		e.DNS = FallbackDNS
	}
	if s.MTUOverride >= 576 {
		e.MTU = s.MTUOverride
	}
	return e
}
