package ovpn

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
)

func TestNetOptions(t *testing.T) {
	for _, c := range []struct {
		name, profile, pushed string
		dns, routes           string
		redirect4, redirect6  bool
	}{
		{name: "usual", pushed: "redirect-gateway def1 bypass-dhcp,dhcp-option DNS 10.8.0.1,dhcp-option DNS 1.1.1.1,dhcp-option DNS 10.8.0.1,route-gateway 10.8.0.1,topology subnet,ifconfig 10.8.0.6 255.255.255.0",
			dns: "[10.8.0.1 1.1.1.1]", redirect4: true},
		{name: "ipv6", pushed: "redirect-gateway def1 ipv6,dhcp-option DNS6 fd00::1", dns: "[fd00::1]", redirect4: true, redirect6: true},
		{name: "only ipv6", pushed: "redirect-gateway ipv6 !ipv4", redirect6: true},
		{name: "new dns option", pushed: "dhcp-option DNS 9.9.9.9,dns server 5 address 10.8.0.5,dns server 1 address 10.8.0.1:53 [fd00::1]:53 10.8.0.2:5353", dns: "[10.8.0.1 fd00::1 10.8.0.5]"},
		{name: "profile first", profile: "dhcp-option DNS 10.0.0.1\nredirect-gateway def1", pushed: "dhcp-option DNS 10.8.0.1", dns: "[10.0.0.1 10.8.0.1]", redirect4: true},
		{name: "some networks", pushed: "route 10.20.0.0 255.255.0.0,route 192.168.5.7,route 172.16.0.0 255.240.0.0 net_gateway,route 10.30.0.0 255.255.0.0 vpn_gateway 5",
			routes: "[10.20.0.0/16 192.168.5.7/32 10.30.0.0/16]"},
		{name: "halves", pushed: "route 0.0.0.0 128.0.0.0,route 128.0.0.0 128.0.0.0", routes: "[0.0.0.0/1 128.0.0.0/1]", redirect4: true},
		{name: "route-nopull", profile: "route-nopull\nroute 10.1.0.0 255.255.0.0", pushed: "redirect-gateway def1,route 10.2.0.0 255.255.0.0,dhcp-option DNS 10.8.0.1", routes: "[10.1.0.0/16]"},
		{name: "pull-filter", profile: "pull-filter accept \"route 10.2.\"\npull-filter ignore \"route \"\npull-filter ignore redirect-gateway", pushed: "redirect-gateway def1,route 10.2.0.0 255.255.0.0,route 10.3.0.0 255.255.0.0", routes: "[10.2.0.0/16]"},
		{name: "nonsense", pushed: "route,route x y,route 10.0.0.0 255.0.255.0,dns server a address 1.1.1.1,dhcp-option DNS,redirect-private,,"},
	} {
		t.Run(c.name, func(t *testing.T) {
			line := ">LOG:1700000000,,PUSH: Received control message: 'PUSH_REPLY," + c.pushed + "'"
			pushed, more, ok := pushedOptions(line)
			if !ok || more {
				t.Fatalf("not read: %v %v", ok, more)
			}
			n := parseNetOptions(config.OVPNOptions(c.profile), pushed)
			if got := strings.TrimPrefix(fmt.Sprint(n.dns), "[]"); got != c.dns {
				t.Errorf("dns %s, want %s", got, c.dns)
			}
			if got := strings.TrimPrefix(fmt.Sprint(n.routes), "[]"); got != c.routes {
				t.Errorf("routes %s, want %s", got, c.routes)
			}
			if n.redirect4 != c.redirect4 || n.redirect6 != c.redirect6 {
				t.Errorf("redirect %v %v", n.redirect4, n.redirect6)
			}
		})
	}
}

func TestCipherLines(t *testing.T) {
	for _, c := range []struct{ profile, server, want string }{
		{"", "AES-256-CBC", "data-ciphers AES-256-GCM:AES-128-GCM:?CHACHA20-POLY1305:?AES-256-CBC|data-ciphers-fallback AES-256-CBC"},
		{"cipher AES-128-CBC", "", "data-ciphers AES-256-GCM:AES-128-GCM:?CHACHA20-POLY1305:?AES-128-CBC:?AES-256-CBC|data-ciphers-fallback AES-128-CBC"},
		{"cipher AES-256-GCM", "BF-CBC", "providers legacy default|data-ciphers AES-256-GCM:AES-128-GCM:?CHACHA20-POLY1305:?BF-CBC|data-ciphers-fallback BF-CBC"},
		{"data-ciphers AES-256-GCM:AES-192-CBC", "AES-256-CBC", "data-ciphers AES-256-GCM:?AES-256-CBC:?AES-192-CBC|data-ciphers-fallback AES-256-CBC"},
		{"", "x\" y", "data-ciphers AES-256-GCM:AES-128-GCM:?CHACHA20-POLY1305"},
	} {
		if got := strings.Join(cipherLines(config.OVPNOptions(c.profile), c.server), "|"); got != c.want {
			t.Errorf("%q %q:\n%s\nwant\n%s", c.profile, c.server, got, c.want)
		}
	}
}

func TestProfileKeepsWhatIsNotOurs(t *testing.T) {
	text := "client\ndhcp-option DNS 1.1.1.1\ndhcp-option DOMAIN x.test\nblock-outside-dns\n<ca>\ndns\nblock-outside-dns\n</ca>\n<connection>\nremote a 1\n</connection>\n"
	got := profileText(text, false)
	if want := "client\ndhcp-option DOMAIN x.test\n<ca>\ndns\nblock-outside-dns\n</ca>\n<connection>\nremote a 1\n</connection>\n"; got != want {
		t.Errorf("got\n%s", got)
	}
	opts := config.OVPNOptions(text)
	if !slices.ContainsFunc(opts, func(o []string) bool { return slices.Equal(o, []string{"remote", "a", "1"}) }) || len(opts) != 5 {
		t.Errorf("options %q", opts)
	}
}
