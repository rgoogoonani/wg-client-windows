package ovpn

import (
	"cmp"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
)

// netOptions is the network setup asked for by a profile and its server.
// OpenVPN tells a management client only part of it (on Windows nothing
// about DNS servers), so it is read from the options themselves.
type netOptions struct {
	dns                  []netip.Addr
	redirect4, redirect6 bool
	routes               []netip.Prefix // IPv4, through the VPN
}

// parseNetOptions reads the profile's options, then the ones the server
// pushed (as OpenVPN logs them).
func parseNetOptions(profile [][]string, pushed []string) netOptions {
	type filter struct{ action, prefix string }
	var filters []filter
	nopull := false
	for _, o := range profile {
		switch {
		case o[0] == "pull-filter" && len(o) == 3:
			filters = append(filters, filter{o[1], o[2]})
		case o[0] == "route-nopull":
			nopull = true
		}
	}
	options := slices.Clone(profile)
pushed:
	for _, p := range pushed {
		for _, f := range filters {
			if strings.HasPrefix(p, f.prefix) {
				if f.action == "accept" {
					break
				}
				continue pushed
			}
		}
		o := strings.Fields(p)
		if len(o) == 0 {
			continue
		}
		if nopull {
			switch o[0] {
			case "redirect-gateway", "route", "dhcp-option", "dns":
				continue
			}
		}
		options = append(options, o)
	}

	var n netOptions
	type server struct {
		order int
		addrs []netip.Addr
	}
	var servers []server
	var dhcp []netip.Addr
	for _, o := range options {
		switch {
		case o[0] == "redirect-gateway":
			n.redirect4 = !slices.Contains(o, "!ipv4")
			n.redirect6 = slices.Contains(o, "ipv6")
		case o[0] == "route" && len(o) >= 2:
			if r, ok := vpnRoute(o); ok {
				n.routes = append(n.routes, r)
			}
		case o[0] == "dhcp-option" && len(o) == 3 && (o[1] == "DNS" || o[1] == "DNS6"):
			if a, err := netip.ParseAddr(o[2]); err == nil {
				dhcp = append(dhcp, a.Unmap())
			}
		case o[0] == "dns" && len(o) >= 5 && o[1] == "server" && o[3] == "address":
			order, err := strconv.Atoi(o[2])
			if err != nil {
				continue
			}
			s := server{order: order}
			for _, v := range o[4:] {
				if a, ok := dnsAddress(v); ok {
					s.addrs = append(s.addrs, a)
				}
			}
			servers = append(servers, s)
		}
	}
	// "dns" replaces the older "dhcp-option DNS" when both are there.
	slices.SortStableFunc(servers, func(a, b server) int { return cmp.Compare(a.order, b.order) })
	for _, s := range servers {
		n.dns = append(n.dns, s.addrs...)
	}
	if len(n.dns) == 0 {
		n.dns = dhcp
	}
	seen := map[netip.Addr]bool{}
	n.dns = slices.DeleteFunc(n.dns, func(a netip.Addr) bool {
		dup := seen[a]
		seen[a] = true
		return dup
	})
	if config.Covers(n.routes, netip.MustParsePrefix("0.0.0.0/0")) {
		n.redirect4 = true // by hand instead of with redirect-gateway
	}
	return n
}

// dnsAddress reads "10.8.0.1", "10.8.0.1:53" or "[fd00::1]:53"; Windows
// knows no other port.
func dnsAddress(s string) (netip.Addr, bool) {
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return a.Unmap(), true
	}
	ap, err := netip.ParseAddrPort(s)
	return ap.Addr().Unmap(), err == nil && ap.Port() == 53
}

// vpnRoute reads "route network [netmask [gateway [metric]]]".
func vpnRoute(o []string) (netip.Prefix, bool) {
	network, err := netip.ParseAddr(o[1])
	if err != nil || !network.Is4() || len(o) > 3 && o[3] == "net_gateway" {
		return netip.Prefix{}, false
	}
	bits := 32
	if len(o) > 2 && o[2] != "default" {
		mask, err := netip.ParseAddr(o[2])
		if err != nil || !mask.Is4() {
			return netip.Prefix{}, false
		}
		ones, size := net.IPMask(mask.AsSlice()).Size()
		if size == 0 {
			return netip.Prefix{}, false
		}
		bits = ones
	}
	return netip.PrefixFrom(network, bits).Masked(), true
}

const pushLog = "PUSH: Received control message: 'PUSH_REPLY,"

// pushedOptions reads the options from OpenVPN's log line about them. more
// is set when the server sends the rest in another message.
func pushedOptions(line string) (opts []string, more, ok bool) {
	_, msg, ok := strings.Cut(line, pushLog)
	if !ok {
		return nil, false, false
	}
	msg = strings.TrimSuffix(strings.TrimSpace(msg), "'")
	for _, o := range strings.Split(msg, ",") {
		if v, found := strings.CutPrefix(o, "push-continuation "); found {
			more = v == "2"
			continue
		}
		opts = append(opts, o)
	}
	return opts, more, true
}

// ovpnCiphers are the data ciphers OpenVPN offers by default.
const ovpnCiphers = "AES-256-GCM:AES-128-GCM:?CHACHA20-POLY1305"

// cipherLines let old servers connect, which OpenVPN refuses by default:
// they name the cipher the server uses ("" when it did not say). They are
// used only after a refusal, because offering an old cipher turns the fast
// kernel driver off.
func cipherLines(profile [][]string, server string) []string {
	base := ovpnCiphers
	var old []string
	add := func(list string) {
		for _, c := range strings.Split(list, ":") {
			c = strings.ToUpper(strings.TrimPrefix(c, "?"))
			if c != "" && !strings.ContainsAny(c, " \t\"'\\") && !slices.Contains(old, c) && !strings.Contains(ovpnCiphers, c) {
				old = append(old, c)
			}
		}
	}
	add(server)
	for _, o := range profile {
		if len(o) != 2 {
			continue
		}
		switch o[0] {
		case "cipher", "data-ciphers-fallback":
			add(o[1])
		case "data-ciphers", "ncp-ciphers":
			base = ""
			add(o[1])
			for _, c := range strings.Split(ovpnCiphers, ":") {
				if strings.Contains(strings.ToUpper(o[1]), strings.TrimPrefix(c, "?")) {
					base += c + ":"
				}
			}
			base = strings.TrimSuffix(base, ":")
			if base == "" {
				base = ovpnCiphers
			}
		}
	}
	if server == "" {
		add("AES-256-CBC:AES-128-CBC")
	}
	var lines []string
	list, legacy := base, false
	for _, c := range old {
		list += ":?" + c
		if !strings.HasPrefix(c, "AES-") && !strings.HasPrefix(c, "CAMELLIA-") && !strings.HasPrefix(c, "ARIA-") {
			legacy = true // BF-CBC, DES, CAST5, ...: OpenSSL 3 keeps them apart
		}
	}
	if legacy {
		lines = append(lines, "providers legacy default")
	}
	lines = append(lines, "data-ciphers "+list)
	if len(old) > 0 {
		lines = append(lines, "data-ciphers-fallback "+old[0])
	}
	return lines
}

// refusal reports whether a log line says that this server cannot be used
// with OpenVPN's defaults, and which options make it work. kind tells the
// reasons apart.
func refusal(profile [][]string, line string) (kind string, lines []string) {
	switch {
	case strings.Contains(line, "failed to negotiate cipher with server"):
		cipher := ""
		if _, rest, ok := strings.Cut(line, "Add the server's cipher ('"); ok {
			cipher, _, _ = strings.Cut(rest, "'")
		}
		return "cipher", cipherLines(profile, cipher)
	case strings.Contains(line, "AUTH_FAILED,Data channel cipher negotiation failed"):
		return "cipher", cipherLines(profile, "")
	case strings.Contains(line, "incompatible with data channel offload"):
		return "dco", []string{"disable-dco"} // compression, usually
	}
	return "", nil
}
