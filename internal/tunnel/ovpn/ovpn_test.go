package ovpn

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// The test binary doubles as a fake openvpn: it reads the config it was
// given, connects to the management port and plays a scripted session.
func TestMain(m *testing.M) {
	if scenario := os.Getenv("WGC_FAKE_OPENVPN"); scenario != "" {
		os.Exit(fakeOpenVPN(scenario))
	}
	os.Exit(m.Run())
}

func fakeOpenVPN(scenario string) int {
	var cfgPath string
	for i, a := range os.Args {
		if a == "--config" && i+1 < len(os.Args) {
			cfgPath = os.Args[i+1]
		}
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		fmt.Println("cannot read config:", err)
		return 1
	}
	if scenario == "badconfig" {
		fmt.Println("Options error: Unrecognized option or missing parameter(s)")
		return 1
	}
	var port string
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) == 3 && f[0] == "management" {
			port = f[2]
		}
	}
	// Report what the config contained so the test can check it.
	if out := os.Getenv("WGC_FAKE_OUT"); out != "" {
		_ = os.WriteFile(out, data, 0o600)
	}
	c, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		fmt.Println("management connect:", err)
		return 1
	}
	defer c.Close()
	r := bufio.NewReader(c)
	send := func(s string) { fmt.Fprintf(c, "%s\r\n", s) }
	// On Windows, OpenVPN loses commands that arrive while it handles
	// another one, and its own messages when a command arrives that it does
	// not wait for. This one stops then.
	undisturbed := func() {
		_ = c.SetReadDeadline(time.Now().Add(15 * time.Millisecond))
		if early, _ := r.Peek(1); len(early) > 0 {
			line, _ := r.ReadString('\n')
			fmt.Printf("a command came too early: %q\n", line)
			os.Exit(4)
		}
		_ = c.SetReadDeadline(time.Time{})
	}
	read := func() (string, error) {
		line, err := r.ReadString('\n')
		if err == nil {
			undisturbed()
		}
		return strings.TrimRight(line, "\r\n"), err
	}
	expect := func(prefix string) string {
		for {
			line, err := read()
			if err != nil {
				os.Exit(3)
			}
			if strings.HasPrefix(line, prefix) {
				send("SUCCESS: " + line)
				return line
			}
			send("SUCCESS: ignored " + line)
		}
	}
	send(">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info")
	send(">HOLD:Waiting for hold release:0")
	expect("hold release")
	undisturbed()
	if scenario == "tls" {
		fmt.Println("TLS Error: TLS key negotiation failed to occur within 60 seconds (check your network connectivity)")
		fmt.Println("TLS Error: TLS handshake failed")
		time.Sleep(100 * time.Millisecond)
		return 1
	}
	send(">PASSWORD:Need 'Auth' username/password")
	user := expect("username ")
	pass := expect("password ")
	if out := os.Getenv("WGC_FAKE_OUT"); out != "" {
		_ = os.WriteFile(out+".auth", []byte(user+"\n"+pass+"\n"), 0o600)
	}
	if scenario == "authfail" {
		send(">PASSWORD:Verification Failed: 'Auth'")
		time.Sleep(200 * time.Millisecond)
		return 1
	}
	if scenario == "oldserver" && !strings.Contains(string(data), "AES-256-CBC") {
		send(">LOG:1700000000,N,OPTIONS ERROR: failed to negotiate cipher with server.  Add the server's cipher ('AES-256-CBC') to --data-ciphers (currently 'AES-256-GCM:AES-128-GCM'), e.g.--data-ciphers AES-256-GCM:AES-128-GCM:AES-256-CBC if you want to connect to this server.")
		expect("signal SIGTERM")
		return 0
	}
	remote := func() {
		send(">REMOTE:vpn.example.com,1194,UDP")
		line := expect("remote ")
		if f, err := os.OpenFile(os.Getenv("WGC_FAKE_OUT")+".remotes", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			fmt.Fprintln(f, line)
			f.Close()
		}
	}
	remote()
	send(">STATE:1700000000,CONNECTING,,,,,,")
	send(">LOG:1700000000,,PUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1,dhcp-option DNS 10.8.0.1,push-continuation 2'")
	send(">LOG:1700000000,,PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.8.0.53,dhcp-option DOMAIN example.com,push-continuation 1'")
	upEnv := func(remote string) {
		send(">UPDOWN:UP")
		for _, kv := range []string{"dev=WG Client OpenVPN", "dev_idx=17", "ifconfig_local=10.8.0.6",
			"ifconfig_netmask=255.255.255.0", "redirect_gateway=1", "remote_1=" + remote} {
			send(">UPDOWN:ENV," + kv)
		}
		send(">UPDOWN:ENV,END")
	}
	upEnv("203.0.113.10")
	send(">STATE:1700000001,CONNECTED,SUCCESS,10.8.0.6,203.0.113.10,1194,,")
	send(">BYTECOUNT:1500,700")
	held := false
	for {
		line, err := read()
		if err != nil {
			return 0
		}
		switch line {
		case "signal SIGUSR1":
			send("SUCCESS: signal SIGUSR1 thrown")
			send(">UPDOWN:DOWN")
			send(">UPDOWN:ENV,dev=WG Client OpenVPN")
			send(">UPDOWN:ENV,END")
			send(">STATE:1700000002,RECONNECTING,SIGUSR1,,,,,")
			send(">HOLD:Waiting for hold release:0")
			held = true
		case "hold release":
			send("SUCCESS: hold release succeeded")
			if !held {
				fmt.Println("released without a hold")
				return 5
			}
			held = false
			undisturbed()
			remote()
			upEnv("203.0.113.11")
			send(">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.6,203.0.113.11,443,,")
			send(">BYTECOUNT:2500,900")
		case "signal SIGTERM":
			send("SUCCESS: signal SIGTERM thrown")
			if scenario == "stubborn" {
				for { // ignore the request; the driver must kill us
					time.Sleep(time.Hour)
				}
			}
			return 0
		default:
			send("SUCCESS: " + line)
		}
	}
}

const sampleProfile = `client
dev tun
proto udp
remote vpn.example.com 1194
auth-user-pass
<ca>
-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----
</ca>
`

func newRequest(t *testing.T, text string, secret store.Secret) *tunnel.Request {
	t.Helper()
	p, err := config.Parse(text, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &tunnel.Request{ProfileID: "p1", Name: "test", Parsed: p, Secret: secret, Logf: t.Logf}
}

// recorder is a Platform that remembers its calls.
type recorder struct {
	mu     sync.Mutex
	ups    []UpInfo
	closed int
	fail   bool
	lines  []string
	server []netip.AddrPort
	// early: the connection counted as up before Up was done.
	early bool
}

func (r *recorder) Server(ep netip.AddrPort) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.server = append(r.server, ep)
}

func (r *recorder) Lines() []string { return r.lines }

func (r *recorder) Up(c *Conn, info UpInfo) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ups = append(r.ups, info)
	r.early = r.early || c.Snapshot().Up
	if r.fail {
		return errors.New("firewall broke")
	}
	return nil
}

func (r *recorder) Close() {
	r.mu.Lock()
	r.closed++
	r.mu.Unlock()
}

func (r *recorder) state() ([]UpInfo, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]UpInfo(nil), r.ups...), r.closed
}

func fakeDriver(t *testing.T, scenario string) (*Driver, string) {
	d, out, _ := fakeDriverRec(t, scenario)
	return d, out
}

func fakeDriverRec(t *testing.T, scenario string) (*Driver, string, *recorder) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(t.TempDir(), "work")
	out := filepath.Join(t.TempDir(), "seen.ovpn")
	rec := &recorder{lines: []string{"dev-node test-adapter"}}
	d := &Driver{
		Exe:      exe,
		WorkDir:  work,
		Platform: func(ctx context.Context, req *tunnel.Request) (Platform, error) { return rec, nil },
		Configure: func(cmd *exec.Cmd) {
			cmd.Env = append(os.Environ(), "WGC_FAKE_OPENVPN="+scenario, "WGC_FAKE_OUT="+out)
		},
		Lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			if host != "vpn.example.com" {
				return nil, fmt.Errorf("unexpected lookup of %q", host)
			}
			return []netip.Addr{netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("203.0.113.11")}, nil
		},
	}
	return d, out, rec
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestConnectAuthStatsRefreshAndClose(t *testing.T) {
	d, out, rec := fakeDriverRec(t, "ok")
	req := newRequest(t, sampleProfile, store.Secret{Username: `re"za`, Password: `p\a"ss word`})
	conn, err := d.Connect(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	c := conn.(*Conn)
	waitFor(t, "connected", func() bool { return conn.Snapshot().Up })
	snap := conn.Snapshot()
	if snap.Rx != 1500 || snap.Tx != 700 || snap.LocalIP != "10.8.0.6" || !snap.SelfHealing {
		t.Fatalf("snapshot = %+v", snap)
	}
	if got := c.TunnelAddr().String(); got != "10.8.0.6" {
		t.Fatalf("tunnel addr = %s", got)
	}
	ups, closed := rec.state()
	if len(ups) != 1 || closed != 0 {
		t.Fatalf("platform calls: ups %d closed %d", len(ups), closed)
	}
	want := UpInfo{
		Dev: "WG Client OpenVPN", DevIndex: 17, LocalIP: netip.MustParseAddr("10.8.0.6"), RedirectGateway: true,
		DNS:    []netip.Addr{netip.MustParseAddr("10.8.0.1"), netip.MustParseAddr("10.8.0.53")},
		Remote: netip.MustParseAddrPort("203.0.113.10:1194"),
	}
	rec.mu.Lock()
	if rec.early {
		t.Error("connected before the network was set up")
	}
	if !slices.Equal(rec.server, []netip.AddrPort{want.Remote}) {
		t.Errorf("servers announced to the platform: %v", rec.server)
	}
	rec.mu.Unlock()
	if !reflect.DeepEqual(ups[0], want) {
		t.Fatalf("up info\n%+v\nwant\n%+v", ups[0], want)
	}
	if !reflect.DeepEqual(c.Info(), want) {
		t.Fatalf("Info() = %+v", c.Info())
	}

	// The config was written with our additions and removed once read.
	seen, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"remote vpn.example.com 1194", "management-client", "management-hold", "management-query-passwords", "auth-retry none", "dev-node test-adapter"} {
		if !strings.Contains(string(seen), want) {
			t.Errorf("config lacks %q", want)
		}
	}
	entries, _ := os.ReadDir(d.WorkDir)
	if len(entries) != 0 {
		t.Errorf("config file left on disk: %v", entries)
	}
	auth, err := os.ReadFile(out + ".auth")
	if err != nil {
		t.Fatal(err)
	}
	wantAuth := `username "Auth" "re\"za"` + "\n" + `password "Auth" "p\\a\"ss word"` + "\n"
	if string(auth) != wantAuth {
		t.Fatalf("credentials sent as\n%s\nwant\n%s", auth, wantAuth)
	}

	// Refresh restarts inside OpenVPN: reconnecting, then connected again.
	if err := conn.Refresh(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "reconnected", func() bool { s := conn.Snapshot(); return s.Up && s.Rx == 2500 })
	waitFor(t, "second up", func() bool { ups, _ := rec.state(); return len(ups) == 2 })
	if ups, _ := rec.state(); ups[1].Remote != netip.MustParseAddrPort("203.0.113.11:443") {
		t.Fatalf("remote after reconnect = %v", ups[1].Remote)
	}

	// The address that worked is tried first again.
	remotes, _ := os.ReadFile(out + ".remotes")
	if string(remotes) != "remote MOD 203.0.113.10 1194\nremote MOD 203.0.113.10 1194\n" {
		t.Errorf("addresses chosen:\n%s", remotes)
	}

	start := time.Now()
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("close took %v", time.Since(start))
	}
	select {
	case <-conn.Done():
	default:
		t.Fatal("done not closed after Close")
	}
	if err := conn.Err(); err != nil {
		t.Fatalf("clean close reported %v", err)
	}
	if _, closed := rec.state(); closed != 1 {
		t.Fatalf("platform closed %d times", closed)
	}
}

func TestPlatformFailureStopsConnection(t *testing.T) {
	d, _, rec := fakeDriverRec(t, "ok")
	rec.fail = true
	conn, err := d.Connect(context.Background(), newRequest(t, sampleProfile, store.Secret{Username: "u", Password: "p"}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case <-conn.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("connection did not end")
	}
	if err := conn.Err(); err == nil || !strings.Contains(err.Error(), "firewall broke") {
		t.Fatalf("err = %v", err)
	}
	if _, closed := rec.state(); closed != 1 {
		t.Fatalf("platform closed %d times", closed)
	}
}

func TestPlatformClosedWhenStartFails(t *testing.T) {
	d, _, rec := fakeDriverRec(t, "badconfig")
	if _, err := d.Connect(context.Background(), newRequest(t, sampleProfile, store.Secret{Username: "u", Password: "p"})); err == nil {
		t.Fatal("expected an error")
	}
	if _, closed := rec.state(); closed != 1 {
		t.Fatalf("platform closed %d times", closed)
	}
}

func TestUpInfo(t *testing.T) {
	u := parseUpInfo(map[string]string{
		"route_redirect_gateway_ipv4": "2", "route_redirect_gateway_ipv6": "1", "ifconfig_ipv6_local": "fd00::2",
		"dev_idx": "x",
	})
	if !u.RedirectGateway || !u.RedirectIPv6 || u.DevIndex != 0 || u.LocalIPv6.String() != "fd00::2" {
		t.Fatalf("%+v", u)
	}
}

// Old servers need ciphers that OpenVPN no longer offers by itself: the
// connection starts again with them, and the next one starts right.
func TestOldServerCipher(t *testing.T) {
	d, out, rec := fakeDriverRec(t, "oldserver")
	req := newRequest(t, sampleProfile, store.Secret{Username: "u", Password: "p"})
	conn, err := d.Connect(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "connected", func() bool { return conn.Snapshot().Up })
	seen, _ := os.ReadFile(out)
	if !strings.Contains(string(seen), "\ndata-ciphers AES-256-GCM:AES-128-GCM:?CHACHA20-POLY1305:?AES-256-CBC\n") ||
		!strings.Contains(string(seen), "\ndata-ciphers-fallback AES-256-CBC\n") {
		t.Errorf("started again with:\n%s", seen)
	}
	if err := conn.Close(); err != nil || conn.Err() != nil {
		t.Fatal(err, conn.Err())
	}
	if _, closed := rec.state(); closed != 1 {
		t.Errorf("platform closed %d times", closed)
	}
	if left, _ := os.ReadDir(d.WorkDir); len(left) != 0 {
		t.Errorf("config files left: %v", left)
	}

	conn, err = d.Connect(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	waitFor(t, "connected again", func() bool { return conn.Snapshot().Up })
	if len(conn.(*Conn).tried) != 0 {
		t.Error("the second connection did not start with the server's cipher")
	}
}

func TestInlineCredentialsFromProfile(t *testing.T) {
	d, out := fakeDriver(t, "ok")
	text := strings.Replace(sampleProfile, "auth-user-pass\n", "<auth-user-pass>\nalice\nsecret\n</auth-user-pass>\n", 1)
	conn, err := d.Connect(context.Background(), newRequest(t, text, store.Secret{}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	waitFor(t, "connected", func() bool { return conn.Snapshot().Up })
	auth, _ := os.ReadFile(out + ".auth")
	if !strings.Contains(string(auth), `"alice"`) || !strings.Contains(string(auth), `"secret"`) {
		t.Fatalf("credentials sent as %s", auth)
	}
}

func TestMissingCredentials(t *testing.T) {
	d, _ := fakeDriver(t, "ok")
	_, err := d.Connect(context.Background(), newRequest(t, sampleProfile, store.Secret{}))
	if code := tunnel.ErrorCode(err); code != tunnel.CodeCredentialsRequired {
		t.Fatalf("err = %v (code %q)", err, code)
	}
}

func TestAuthFailure(t *testing.T) {
	d, _ := fakeDriver(t, "authfail")
	conn, err := d.Connect(context.Background(), newRequest(t, sampleProfile, store.Secret{Username: "u", Password: "wrong"}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case <-conn.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("connection did not end")
	}
	if code := tunnel.ErrorCode(conn.Err()); code != tunnel.CodeAuthFailed {
		t.Fatalf("err = %v (code %q)", conn.Err(), code)
	}
	if !tunnel.IsFatal(conn.Err()) {
		t.Fatal("auth failure should not be retried")
	}
}

func TestTLSFailure(t *testing.T) {
	d, _ := fakeDriver(t, "tls")
	conn, err := d.Connect(context.Background(), newRequest(t, sampleProfile, store.Secret{Username: "u", Password: "p"}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case <-conn.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("connection did not end")
	}
	if code := tunnel.ErrorCode(conn.Err()); code != tunnel.CodeTLSFailed {
		t.Fatalf("err = %v (code %q)", conn.Err(), code)
	}
}

func TestBadConfigAndMissingExe(t *testing.T) {
	d, _ := fakeDriver(t, "badconfig")
	_, err := d.Connect(context.Background(), newRequest(t, sampleProfile, store.Secret{Username: "u", Password: "p"}))
	if code := tunnel.ErrorCode(err); code != tunnel.CodeConfigInvalid || !strings.Contains(err.Error(), "Options error") {
		t.Fatalf("err = %v (code %q)", err, code)
	}
	entries, _ := os.ReadDir(d.WorkDir)
	if len(entries) != 0 {
		t.Errorf("config file left on disk: %v", entries)
	}

	d.Exe = filepath.Join(t.TempDir(), "missing-openvpn")
	_, err = d.Connect(context.Background(), newRequest(t, sampleProfile, store.Secret{Username: "u", Password: "p"}))
	if code := tunnel.ErrorCode(err); code != tunnel.CodeOpenVPNMissing {
		t.Fatalf("err = %v (code %q)", err, code)
	}

	wg, err := config.Parse("[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.Connect(context.Background(), &tunnel.Request{Parsed: wg})
	if code := tunnel.ErrorCode(err); code != tunnel.CodeConfigInvalid {
		t.Fatalf("err = %v (code %q)", err, code)
	}
}

func TestStubbornProcessIsKilled(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	d, _ := fakeDriver(t, "stubborn")
	conn, err := d.Connect(context.Background(), newRequest(t, sampleProfile, store.Secret{Username: "u", Password: "p"}))
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "connected", func() bool { return conn.Snapshot().Up })
	start := time.Now()
	_ = conn.Close()
	if el := time.Since(start); el < 5*time.Second || el > 10*time.Second {
		t.Fatalf("close took %v", el)
	}
}

func TestCancelledContext(t *testing.T) {
	d, _ := fakeDriver(t, "ok")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := d.Connect(ctx, newRequest(t, sampleProfile, store.Secret{Username: "u", Password: "p"}))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestProbeProfileDropsNetworkSettings(t *testing.T) {
	in := "client\r\ndev tun\nredirect-gateway def1 bypass-dhcp\n  dhcp-option DNS 1.1.1.1\n--block-outside-dns\n" +
		"dns server 0 address 9.9.9.9\nregister-dns\ndev-node \"My TAP\"\nremote a.example 1194\n" +
		"<ca>\nredirect-gateway inside a block stays\n</ca>\n<tls-crypt>\ndns x\n</tls-crypt>\nverb 3\n"
	want := "client\r\ndev tun\nremote a.example 1194\n" +
		"<ca>\nredirect-gateway inside a block stays\n</ca>\n<tls-crypt>\ndns x\n</tls-crypt>\nverb 3\n"
	if got := profileText(in, true); got != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
}

func TestProbeUsesProbePlatformAndLines(t *testing.T) {
	d, out, rec := fakeDriverRec(t, "ok")
	probeRec := &recorder{lines: []string{"disable-dco"}}
	d.ProbePlatform = func(ctx context.Context, req *tunnel.Request) (Platform, error) { return probeRec, nil }
	profile := strings.Replace(sampleProfile, "client\n", "client\nredirect-gateway def1\nblock-outside-dns\n", 1)
	c, err := d.Probe(context.Background(), newRequest(t, profile, store.Secret{Username: "u", Password: "p"}))
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "connected", func() bool { return c.Snapshot().Up })
	if ups, _ := rec.state(); len(ups) != 0 {
		t.Fatalf("the connection platform was used for a test: %+v", ups)
	}
	if ups, _ := probeRec.state(); len(ups) != 1 {
		t.Fatalf("probe platform ups = %d", len(ups))
	}
	seen, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(seen)
	for _, want := range append([]string{"disable-dco", "remote vpn.example.com 1194"}, probeLines...) {
		if !strings.Contains(cfg, want) {
			t.Errorf("config lacks %q", want)
		}
	}
	for _, bad := range []string{"redirect-gateway def1", "\nblock-outside-dns", "dev-node test-adapter"} {
		if strings.Contains(cfg, bad) {
			t.Errorf("config keeps %q", bad)
		}
	}
	if c.SocketControl() == nil {
		t.Fatal("no socket control for a test connection")
	}
	// Only IPv4 TCP / UDP can be bound to the tunnel.
	if _, err := c.DialContext(context.Background(), "ip4:icmp", "127.0.0.1"); err == nil {
		t.Fatal("raw dial allowed")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, closed := probeRec.state(); closed != 1 {
		t.Fatalf("probe platform closed %d times", closed)
	}

	// A normal connection binds nothing.
	conn, err := d.Connect(context.Background(), newRequest(t, sampleProfile, store.Secret{Username: "u", Password: "p"}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// (The fake only stops once connected.)
	waitFor(t, "connected", func() bool { return conn.Snapshot().Up })
	if conn.(*Conn).SocketControl() != nil {
		t.Fatal("socket control on a normal connection")
	}
}
