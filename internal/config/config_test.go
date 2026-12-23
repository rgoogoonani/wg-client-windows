package config

import (
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

func randKey(t *testing.T) string {
	t.Helper()
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k[:])
}

func awgSample(t *testing.T) string {
	return `# exported by some panel
[Interface]
PrivateKey = ` + randKey(t) + `
Address = 10.8.1.2/32, fd00::2/128
DNS = 1.1.1.1, 8.8.8.8, corp.local
MTU = 1280
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 18
S3 = 20
S4 = 23
H1 = 100000-100100
H2 = 200000-200100
H3 = 300000
H4 = 400000-400100
I1 = <r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>
I2 =
HeaderProtectionKey = ` + randKey(t) + `
ContentPaddingAddition = 0-16
RekeyAfterTime = 110-130
RandomTrailers = true
DisableCookies = false
J1 = <b 0x1234>
Itime = 60
PostUp = calc.exe

[Peer]
PublicKey = ` + randKey(t) + `
PresharedKey = ` + randKey(t) + `
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.com:51820
PersistentKeepalive = 25
`
}

func TestParseAWGFull(t *testing.T) {
	p, err := Parse(awgSample(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.Protocol != ProtoAmneziaWG {
		t.Fatalf("protocol = %s", p.Protocol)
	}
	wg := p.WG
	if wg.Interface.Jc != 4 || wg.Interface.S4 != 23 || wg.Interface.H3 != "300000" {
		t.Fatalf("obfuscation not parsed: %+v", wg.Interface)
	}
	if wg.Interface.I[0] == "" || wg.Interface.I[1] != "" {
		t.Fatalf("I packets wrong: %q", wg.Interface.I)
	}
	if wg.Interface.HeaderProtectionKey == nil || wg.Interface.RandomTrailers == nil || !*wg.Interface.RandomTrailers {
		t.Fatal("v3 options not parsed")
	}
	if len(wg.Interface.DNS) != 2 || len(wg.Interface.DNSSearch) != 1 {
		t.Fatalf("dns = %v search = %v", wg.Interface.DNS, wg.Interface.DNSSearch)
	}
	if v4, v6 := wg.HasDefaultRoute(); !v4 || !v6 {
		t.Fatal("default route not detected")
	}
	if len(p.Warnings) != 3 {
		t.Fatalf("expected 3 warnings (J1, Itime, PostUp), got %v", p.Warnings)
	}
	if got := p.Server(); got != "vpn.example.com:51820" {
		t.Fatalf("server = %q", got)
	}
	// Round trip through the writer.
	p2, err := Parse(p.Text, nil)
	if err != nil {
		t.Fatalf("re-parse: %v\n%s", err, p.Text)
	}
	if p2.WG.String() != p.Text {
		t.Fatalf("round trip mismatch:\n%s\n---\n%s", p.Text, p2.WG.String())
	}
	if len(p2.Warnings) != 0 {
		t.Fatalf("canonical text must not produce warnings: %v", p2.Warnings)
	}
}

// TestUAPIAcceptedByDevice feeds our UAPI output into a real amneziawg-go
// device to make sure every key we emit is understood.
func TestUAPIAcceptedByDevice(t *testing.T) {
	p, err := Parse(awgSample(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	tn := tuntest.NewChannelTUN()
	bind := bindtest.NewChannelBinds()[0]
	dev := device.NewDevice(tn.TUN(), bind, device.NewLogger(device.LogLevelError, ""))
	defer dev.Close()
	uapi := p.WG.ToUAPI(map[int]netip.AddrPort{0: netip.MustParseAddrPort("127.0.0.1:51820")})
	if err := dev.IpcSet(uapi); err != nil {
		t.Fatalf("device rejected UAPI: %v\n%s", err, uapi)
	}
	got, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"jc=4", "s4=23", "h1=100000-100100", "endpoint=127.0.0.1:51820", "allowed_ip=0.0.0.0/0"} {
		if !strings.Contains(got, want) {
			t.Errorf("device config missing %q:\n%s", want, got)
		}
	}
}

func TestParsePlainWireGuardUTF16(t *testing.T) {
	cfg := "[Interface]\r\nPrivateKey = " + randKey(t) + "\r\nAddress = 10.0.0.2/24\r\n\r\n[Peer]\r\nPublicKey = " + randKey(t) + "\r\nAllowedIPs = 10.0.0.0/24\r\nEndpoint = [2001:db8::1]:51820\r\n"
	// UTF-16 LE with BOM, as written by Notepad.
	var b bytes.Buffer
	b.Write([]byte{0xFF, 0xFE})
	for _, r := range cfg {
		_ = binary.Write(&b, binary.LittleEndian, uint16(r))
	}
	p, err := Parse(b.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.Protocol != ProtoWireGuard {
		t.Fatalf("protocol = %s", p.Protocol)
	}
	if p.WG.Peers[0].Endpoint.Host != "2001:db8::1" {
		t.Fatalf("endpoint = %+v", p.WG.Peers[0].Endpoint)
	}
	if p.WG.EffectiveMTU() != DefaultMTUWireGuard {
		t.Fatal("wrong default MTU")
	}
}

func TestParseWGErrors(t *testing.T) {
	pk, pub := randKey(t), randKey(t)
	cases := map[string]string{
		"no private key": "[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + pub + "\nAllowedIPs = 0.0.0.0/0\n",
		"bad key":        "[Interface]\nPrivateKey = abc\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + pub + "\n",
		"no peer":        "[Interface]\nPrivateKey = " + pk + "\nAddress = 10.0.0.2/32\n",
		"bad endpoint":   "[Interface]\nPrivateKey = " + pk + "\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + pub + "\nEndpoint = host\n",
		"bad h1":         "[Interface]\nPrivateKey = " + pk + "\nAddress = 10.0.0.2/32\nH1 = 5-3\n[Peer]\nPublicKey = " + pub + "\n",
		"hpk small s":    "[Interface]\nPrivateKey = " + pk + "\nAddress = 10.0.0.2/32\nS1 = 5\nHeaderProtectionKey = " + randKey(t) + "\n[Peer]\nPublicKey = " + pub + "\n",
		"bad i packet":   "[Interface]\nPrivateKey = " + pk + "\nAddress = 10.0.0.2/32\nI1 = <b 0x123>\n[Peer]\nPublicKey = " + pub + "\n",
		"jmin > jmax":    "[Interface]\nPrivateKey = " + pk + "\nAddress = 10.0.0.2/32\nJc = 3\nJmin = 90\nJmax = 10\n[Peer]\nPublicKey = " + pub + "\n",
	}
	for name, c := range cases {
		if _, err := Parse(c, nil); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

const testCA = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ\n-----END CERTIFICATE-----"

func TestParseOVPNInlineAndSanitize(t *testing.T) {
	ovpn := `client
dev tun
proto tcp-client
remote vpn1.example.com 443
remote 203.0.113.10 1194 udp
resolv-retry infinite
nobind
script-security 2
up "C:\\evil.bat"
plugin evil.dll
management 0.0.0.0 7505
log C:\\Windows\\System32\\x.log
auth-user-pass
cipher AES-256-GCM
<ca>
` + testCA + `
</ca>
<auth-user-pass>
alice
s3cret
</auth-user-pass>
`
	p, err := Parse(ovpn, nil)
	if err != nil {
		t.Fatal(err)
	}
	ov := p.OVPN
	if p.Protocol != ProtoOpenVPN {
		t.Fatal("not detected as OpenVPN")
	}
	for _, bad := range []string{"script-security", "evil", "management", "log ", "alice"} {
		if strings.Contains(ov.Text, bad) {
			t.Errorf("sanitized text still contains %q:\n%s", bad, ov.Text)
		}
	}
	if ov.Username != "alice" || ov.Password != "s3cret" || ov.NeedsCredentials {
		t.Fatalf("credentials: %+v", ov)
	}
	if !strings.Contains(ov.Text, "auth-user-pass\n") || !strings.Contains(ov.Text, "<ca>") {
		t.Fatalf("missing directives:\n%s", ov.Text)
	}
	if len(ov.Remotes) != 2 || ov.Remotes[0].Proto != "tcp" || ov.Remotes[0].Port != 443 || ov.Remotes[1].Proto != "udp" {
		t.Fatalf("remotes = %+v", ov.Remotes)
	}
	if len(p.Warnings) == 0 {
		t.Fatal("expected warnings for removed options")
	}
}

func TestParseOVPNFileReferences(t *testing.T) {
	files := map[string][]byte{
		"configs/ca.crt":    []byte(testCA),
		"configs/user.crt":  []byte("-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----"),
		"configs/user.key":  []byte("-----BEGIN PRIVATE KEY-----\nBBB\n-----END PRIVATE KEY-----"),
		"configs/ta.key":    []byte("-----BEGIN OpenVPN Static key V1-----\nCCC\n-----END OpenVPN Static key V1-----"),
		"configs/login.txt": []byte("bob\npw\n"),
	}
	ovpn := "client\ndev tun\nremote 198.51.100.1\nca ca.crt\ncert user.crt\nkey user.key\ntls-auth ta.key 1\nauth-user-pass login.txt\n"
	p, err := Parse(ovpn, FileLookupFromMap(files, "configs"))
	if err != nil {
		t.Fatal(err)
	}
	ov := p.OVPN
	for _, want := range []string{"<ca>", "<cert>", "<key>", "<tls-auth>", "key-direction 1"} {
		if !strings.Contains(ov.Text, want) {
			t.Errorf("missing %q in:\n%s", want, ov.Text)
		}
	}
	if strings.Contains(ov.Text, "ca.crt") {
		t.Error("file reference left in text")
	}
	if ov.Username != "bob" || ov.Password != "pw" {
		t.Fatalf("creds %q %q", ov.Username, ov.Password)
	}
	if ov.Remotes[0].Port != 1194 || ov.Remotes[0].Proto != "udp" {
		t.Fatalf("defaults not applied: %+v", ov.Remotes)
	}
	// Missing file -> clear error.
	if _, err := Parse("client\ndev tun\nremote 1.2.3.4\nca missing.crt\nauth-user-pass\n", FileLookupFromMap(nil, "")); err == nil || !strings.Contains(err.Error(), "missing.crt") {
		t.Fatalf("expected missing file error, got %v", err)
	}
}

func TestParseOVPNNeedsCredentials(t *testing.T) {
	p, err := Parse("client\ndev tun\nremote 1.2.3.4 1194\n<ca>\n"+testCA+"\n</ca>\nauth-user-pass\n", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !p.OVPN.NeedsCredentials {
		t.Fatal("expected NeedsCredentials")
	}
}

func makeAmneziaKey(t *testing.T, v any) string {
	t.Helper()
	js, _ := json.Marshal(v)
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write(js)
	w.Close()
	buf := make([]byte, 4, 4+z.Len())
	binary.BigEndian.PutUint32(buf, uint32(len(js)))
	buf = append(buf, z.Bytes()...)
	return "vpn://" + base64.RawURLEncoding.EncodeToString(buf)
}

func TestParseAmneziaKey(t *testing.T) {
	wgText := strings.ReplaceAll(awgSample(t), "DNS = 1.1.1.1, 8.8.8.8, corp.local", "DNS = $PRIMARY_DNS, $SECONDARY_DNS")
	last, _ := json.Marshal(map[string]any{"config": wgText, "hostName": "vpn.example.com"})
	key := makeAmneziaKey(t, map[string]any{
		"containers": []any{
			map[string]any{"container": "amnezia-xray", "xray": map[string]any{"last_config": "{}"}},
			map[string]any{"container": "amnezia-awg", "awg": map[string]any{"last_config": string(last)}},
		},
		"defaultContainer": "amnezia-awg",
		"description":      "Germany 🇩🇪",
		"dns1":             "9.9.9.9",
		"hostName":         "vpn.example.com",
	})
	p, err := Parse("  "+key+"\n", nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.Protocol != ProtoAmneziaWG || p.Name != "Germany 🇩🇪" {
		t.Fatalf("got %s %q", p.Protocol, p.Name)
	}
	if p.WG.Interface.DNS[0].String() != "9.9.9.9" || p.WG.Interface.DNS[1].String() != "1.0.0.1" {
		t.Fatalf("dns placeholders: %v", p.WG.Interface.DNS)
	}
	// Found inside surrounding chat text.
	keys := FindAmneziaKeys("here is your key: " + key + " enjoy!")
	if len(keys) != 1 || keys[0] != key {
		t.Fatalf("FindAmneziaKeys = %v", keys)
	}
	// Subscription keys are rejected with a helpful message.
	if _, err := Parse(makeAmneziaKey(t, map[string]any{"api_config": map[string]any{"a": 1}}), nil); err == nil || !strings.Contains(err.Error(), "subscription") {
		t.Fatalf("subscription key: %v", err)
	}
}

func TestNotAConfig(t *testing.T) {
	for _, s := range []string{"", "hello world", "vpn://!!!", "{\"a\":1}"} {
		if _, err := Parse(s, nil); err == nil {
			t.Errorf("%q: expected error", s)
		}
	}
}

func TestSplitOVPNArgs(t *testing.T) {
	got := splitOVPNArgs(`remote "my host" 443 tcp # comment`)
	want := []string{"remote", "my host", "443", "tcp"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q", got)
	}
}

func TestHasDefaultRoute(t *testing.T) {
	for _, c := range []struct {
		ips    []string
		v4, v6 bool
	}{
		{[]string{"0.0.0.0/0", "::/0"}, true, true},
		{[]string{"0.0.0.0/1", "128.0.0.0/1"}, true, false},
		{[]string{"0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/1", "::/1", "8000::/1"}, true, true},
		{[]string{"0.0.0.0/1"}, false, false},
		{[]string{"10.0.0.0/8", "192.168.0.0/16", "fd00::/8"}, false, false},
		{nil, false, false},
	} {
		cfg := &WGConfig{Peers: []WGPeer{{}}}
		for _, s := range c.ips {
			cfg.Peers[0].AllowedIPs = append(cfg.Peers[0].AllowedIPs, netip.MustParsePrefix(s))
		}
		if v4, v6 := cfg.HasDefaultRoute(); v4 != c.v4 || v6 != c.v6 {
			t.Errorf("%v: %v %v", c.ips, v4, v6)
		}
	}
}
