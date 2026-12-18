package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// Default MTUs used when a config does not specify one. 1376 matches the
// official Amnezia desktop client; plain WireGuard keeps the WireGuard default.
const (
	DefaultMTUAmnezia   = 1376
	DefaultMTUWireGuard = 1420
)

// EffectiveMTU returns the MTU to configure on the tunnel interface.
func (c *WGConfig) EffectiveMTU() int {
	if c.Interface.MTU != 0 {
		return int(c.Interface.MTU)
	}
	if c.IsAmnezia() {
		return DefaultMTUAmnezia
	}
	return DefaultMTUWireGuard
}

func boolUAPI(b *bool) string {
	if b != nil && *b {
		return "true"
	}
	return "false"
}

// ToUAPI renders the device configuration in the UAPI (wg set) protocol.
// resolved maps each peer index to the IP address its endpoint resolved to;
// peers without an entry keep their endpoint unset.
func (c *WGConfig) ToUAPI(resolved map[int]netip.AddrPort) string {
	var b strings.Builder
	in := &c.Interface
	fmt.Fprintf(&b, "private_key=%s\n", in.PrivateKey.Hex())
	if in.ListenPort != 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", in.ListenPort)
	}
	writeInt := func(k string, v int) {
		if v != 0 {
			fmt.Fprintf(&b, "%s=%d\n", k, v)
		}
	}
	writeInt("jc", in.Jc)
	writeInt("jmin", in.Jmin)
	writeInt("jmax", in.Jmax)
	writeInt("s1", in.S1)
	writeInt("s2", in.S2)
	writeInt("s3", in.S3)
	writeInt("s4", in.S4)
	for i, h := range []string{in.H1, in.H2, in.H3, in.H4} {
		if h != "" {
			fmt.Fprintf(&b, "h%d=%s\n", i+1, h)
		}
	}
	for i, p := range in.I {
		if p != "" {
			fmt.Fprintf(&b, "i%d=%s\n", i+1, p)
		}
	}
	if in.HeaderProtectionKey != nil {
		fmt.Fprintf(&b, "header_protection_key=%s\n", in.HeaderProtectionKey.Hex())
	}
	writeStr := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, "%s=%s\n", k, v)
		}
	}
	writeStr("content_padding_addition", in.ContentPaddingAddition)
	writeStr("rekey_after_time", in.RekeyAfterTime)
	writeStr("rekey_timeout", in.RekeyTimeout)
	writeStr("reject_after_time", in.RejectAfterTime)
	writeStr("keepalive_timeout", in.KeepaliveTimeout)
	writeStr("max_handshake_attempts", in.MaxHandshakeAttempts)
	if in.RandomTrailers != nil {
		fmt.Fprintf(&b, "random_trailers=%s\n", boolUAPI(in.RandomTrailers))
	}
	if in.DisableCookies != nil {
		fmt.Fprintf(&b, "disable_cookies=%s\n", boolUAPI(in.DisableCookies))
	}
	b.WriteString("replace_peers=true\n")
	for i, p := range c.Peers {
		fmt.Fprintf(&b, "public_key=%s\n", p.PublicKey.Hex())
		if p.PresharedKey != nil {
			fmt.Fprintf(&b, "preshared_key=%s\n", p.PresharedKey.Hex())
		}
		if ap, ok := resolved[i]; ok && ap.IsValid() {
			fmt.Fprintf(&b, "endpoint=%s\n", ap.String())
		}
		ka := p.PersistentKeepalive
		if ka == "" {
			ka = "0"
		}
		fmt.Fprintf(&b, "persistent_keepalive_interval=%s\n", ka)
		b.WriteString("replace_allowed_ips=true\n")
		for _, a := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", a.String())
		}
	}
	return b.String()
}

// String renders the config back into wg-quick format.
func (c *WGConfig) String() string {
	var b strings.Builder
	in := &c.Interface
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", in.PrivateKey.Base64())
	if len(in.Addresses) > 0 {
		fmt.Fprintf(&b, "Address = %s\n", joinPrefixes(in.Addresses))
	}
	if in.ListenPort != 0 {
		fmt.Fprintf(&b, "ListenPort = %d\n", in.ListenPort)
	}
	if in.MTU != 0 {
		fmt.Fprintf(&b, "MTU = %d\n", in.MTU)
	}
	if len(in.DNS)+len(in.DNSSearch) > 0 {
		var dns []string
		for _, d := range in.DNS {
			dns = append(dns, d.String())
		}
		dns = append(dns, in.DNSSearch...)
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(dns, ", "))
	}
	writeInt := func(k string, v int) {
		if v != 0 {
			fmt.Fprintf(&b, "%s = %d\n", k, v)
		}
	}
	writeInt("Jc", in.Jc)
	writeInt("Jmin", in.Jmin)
	writeInt("Jmax", in.Jmax)
	writeInt("S1", in.S1)
	writeInt("S2", in.S2)
	writeInt("S3", in.S3)
	writeInt("S4", in.S4)
	for i, h := range []string{in.H1, in.H2, in.H3, in.H4} {
		if h != "" {
			fmt.Fprintf(&b, "H%d = %s\n", i+1, h)
		}
	}
	for i, p := range in.I {
		if p != "" {
			fmt.Fprintf(&b, "I%d = %s\n", i+1, p)
		}
	}
	if in.HeaderProtectionKey != nil {
		fmt.Fprintf(&b, "HeaderProtectionKey = %s\n", in.HeaderProtectionKey.Base64())
	}
	writeStr := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, "%s = %s\n", k, v)
		}
	}
	writeStr("ContentPaddingAddition", in.ContentPaddingAddition)
	writeStr("RekeyAfterTime", in.RekeyAfterTime)
	writeStr("RekeyTimeout", in.RekeyTimeout)
	writeStr("RejectAfterTime", in.RejectAfterTime)
	writeStr("KeepaliveTimeout", in.KeepaliveTimeout)
	writeStr("MaxHandshakeAttempts", in.MaxHandshakeAttempts)
	if in.RandomTrailers != nil {
		fmt.Fprintf(&b, "RandomTrailers = %s\n", boolUAPI(in.RandomTrailers))
	}
	if in.DisableCookies != nil {
		fmt.Fprintf(&b, "DisableCookies = %s\n", boolUAPI(in.DisableCookies))
	}
	for _, p := range c.Peers {
		b.WriteString("\n[Peer]\n")
		fmt.Fprintf(&b, "PublicKey = %s\n", p.PublicKey.Base64())
		if p.PresharedKey != nil {
			fmt.Fprintf(&b, "PresharedKey = %s\n", p.PresharedKey.Base64())
		}
		if len(p.AllowedIPs) > 0 {
			fmt.Fprintf(&b, "AllowedIPs = %s\n", joinPrefixes(p.AllowedIPs))
		}
		if !p.Endpoint.IsEmpty() {
			fmt.Fprintf(&b, "Endpoint = %s\n", p.Endpoint.String())
		}
		if p.PersistentKeepalive != "" && p.PersistentKeepalive != "0" {
			fmt.Fprintf(&b, "PersistentKeepalive = %s\n", p.PersistentKeepalive)
		}
	}
	return b.String()
}

func joinPrefixes(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ", ")
}
