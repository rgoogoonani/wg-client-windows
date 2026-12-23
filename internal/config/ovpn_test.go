package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func ovpnWith(extra string) string {
	return "client\ndev tun\nremote 192.0.2.1 1194\nauth-user-pass\n<ca>\n" + testCA + "\n</ca>\n" + extra + "\n"
}

// A config comes from sellers and subscriptions while OpenVPN runs as the
// system account: nothing in it may reach a plugin, a script or a file.
func TestParseOVPNCannotRunCode(t *testing.T) {
	long := strings.Repeat("A", 255-len("</ca>"))
	cases := map[string]string{
		"plain":               `plugin C:\\evil.dll`,
		"dashes":              `--plugin C:\\evil.dll`,
		"more dashes":         `----plugin C:\\evil.dll`,
		"setenv opt":          `setenv opt plugin C:\\evil.dll`,
		"setenv opt twice":    `setenv opt setenv opt plugin C:\\evil.dll`,
		"setenv opt dashes":   `--setenv opt plugin C:\\evil.dll`,
		"quoted":              `"plugin" C:\\evil.dll`,
		"vertical tab":        "plugin\vC:\\\\evil.dll",
		"form feed":           "\fplugin\fC:\\\\evil.dll",
		"upper case":          `PLUGIN C:\\evil.dll`,
		"closing tag suffix":  "<cert>\nx\n</cert>junk\nplugin C:\\\\evil.dll\n<key>\ny\n</key>",
		"unknown block":       "<plugin>\nC:\\\\evil.dll\n</plugin>",
		"unknown block 2":     "<foo>\nx\n</foo> \nplugin C:\\\\evil.dll",
		"up script":           `setenv opt up C:\\evil.bat`,
		"provider library":    `providers C:\\evil.dll legacy default`,
		"proxy password file": `socks-proxy 203.0.113.5 1080 C:\\evil.dll`,
		"environment":         `setenv OPENSSL_CONF C:\\evil.dll`,
		"unknown option":      `future-plugin C:\\evil.dll`,
	}
	for name, extra := range cases {
		p, err := Parse(ovpnWith(extra), nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if strings.Contains(p.OVPN.Text, "evil") {
			t.Errorf("%s: still in the config:\n%s", name, p.OVPN.Text)
		}
	}
	refused := map[string]string{
		"closing tag after a long line": "<cert>\n" + long + "</cert>plugin evil\n</cert>",
		"closing tag of connection":     "<connection>\nremote 192.0.2.2\n<tls-auth>\n</connection>\nplugin evil\n</tls-auth>\n</connection>",
		"connection not closed":         "<connection>\nremote 192.0.2.2",
		"line longer than OpenVPN's":    "remote-cert-eku \"" + strings.Repeat("a", 300) + "\"",
	}
	for name, extra := range refused {
		if p, err := Parse(ovpnWith(extra), nil); err == nil {
			t.Errorf("%s: accepted:\n%s", name, p.OVPN.Text)
		}
	}
	// The same through files next to the config.
	files := map[string][]byte{"c.crt": []byte("x\n</cert>\nplugin evil\n")}
	if _, err := Parse(ovpnWith("cert c.crt"), FileLookupFromMap(files, "")); err == nil {
		t.Error("a certificate file that closes its own block was accepted")
	}
}

func TestParseOVPNKeepsClientOptions(t *testing.T) {
	p, err := Parse(ovpnWith(`remote-cert-tls server
verify-x509-name "server name" name
data-ciphers AES-256-GCM:AES-128-GCM
providers legacy default
setenv UV_ID abc
setenv FORWARD_COMPATIBLE 1
setenv opt block-outside-dns
socks-proxy 127.0.0.1 1080
tls-auth [inline] 1
<tls-auth>
KEY
</tls-auth>
<connection>
remote 192.0.2.9
port 443
proto tcp-client
</connection>
verb 5
ncp-disable`), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"remote-cert-tls server\n", "verify-x509-name \"server name\" name\n", "data-ciphers AES-256-GCM:AES-128-GCM\n",
		"providers legacy default\n", "setenv UV_ID abc\n", "setenv FORWARD_COMPATIBLE 1\n", "\nblock-outside-dns\n",
		"socks-proxy 127.0.0.1 1080\n", "key-direction 1\n", "<tls-auth>\nKEY\n</tls-auth>\n",
	} {
		if !strings.Contains(p.OVPN.Text, want) {
			t.Errorf("missing %q in\n%s", want, p.OVPN.Text)
		}
	}
	for _, gone := range []string{"verb", "ncp-disable", "[inline]"} {
		if strings.Contains(p.OVPN.Text, gone) {
			t.Errorf("%q should have been removed", gone)
		}
	}
	if r := p.OVPN.Remotes[1]; r.Port != 443 || r.Proto != "tcp" {
		t.Errorf("port and proto after remote are ignored in <connection>: %+v", r)
	}
	// A stored profile is parsed again before each connection.
	again, err := Parse(p.OVPN.Text, nil)
	if err != nil || again.OVPN.Text != p.OVPN.Text {
		t.Errorf("parsing the result changes it (%v):\n%s", err, again.OVPN.Text)
	}
}

// The real OpenVPN must agree with our reading of a config: whatever it is
// given, no plugin line may survive (plugin loading fails loudly).
func TestOVPNFilterAgainstOpenVPN(t *testing.T) {
	exe, err := exec.LookPath("openvpn")
	if err != nil {
		t.Skip("openvpn is not installed")
	}
	run := func(text string) string {
		f := filepath.Join(t.TempDir(), "c.ovpn")
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		// --show-gateway style commands skip option checks; an unknown
		// address family makes OpenVPN stop right after reading the config.
		out, _ := exec.Command(exe, "--config", f, "--verb", "4", "--proto", "bogus").CombinedOutput()
		return string(out)
	}
	for _, extra := range []string{"setenv opt plugin /nonexistent/evil.so", "<cert>\nx\n</cert>junk\nplugin /nonexistent/evil.so", "mute 1\nplugin\v/nonexistent/evil.so"} {
		p, err := Parse(ovpnWith(extra), nil)
		if err != nil {
			t.Fatal(err)
		}
		if out := run(p.OVPN.Text); strings.Contains(out, "evil") {
			t.Errorf("OpenVPN still sees the plugin of %q:\n%s", extra, out)
		}
	}
}
