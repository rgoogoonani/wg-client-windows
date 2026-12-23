//go:build linux

package split

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
	"github.com/rgoogoonani/wg-client-windows/internal/testutil/awgserver"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel/awg"
)

// portOwner maps local ports of test sockets to program names.
type portOwner struct {
	mu    sync.Mutex
	ports map[uint16]string
}

func (o *portOwner) Lookup(network string, local netip.AddrPort) (App, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	name, ok := o.ports[local.Port()]
	if !ok {
		return App{Name: "other.exe", Path: `C:\Other\other.exe`, PID: 2}, true
	}
	return App{Name: name, Path: `C:\Games\` + name, PID: 1}, true
}

// mapDialer stands in for the physical network: it only reaches the
// addresses in its map (redirected to local test servers).
type mapDialer struct {
	mu   sync.Mutex
	m    map[string]string
	used []string
}

func (d *mapDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	to, ok := d.m[network+" "+addr]
	d.used = append(d.used, network+" "+addr)
	d.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("direct network cannot reach %s", addr)
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, to)
}

func run(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %s: %v %s", strings.Join(args, " "), err, out)
	}
}

func dnsServer(t *testing.T, answers map[string]netip.Addr) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true})
			b.StartQuestions()
			b.Question(q)
			if a, ok := answers[q.Name.String()]; ok && q.Type == dnsmessage.TypeA {
				b.StartAnswers()
				b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 300}, dnsmessage.AResource{A: a.As4()})
			}
			out, _ := b.Finish()
			pc.WriteTo(out, from)
		}
	}()
	return pc.LocalAddr().String()
}

func lookup(t *testing.T, name string) (netip.Addr, error) {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", "198.18.0.2:53")
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	addrs, err := r.LookupNetIP(ctx, "ip4", name)
	if err != nil {
		return netip.Addr{}, err
	}
	return addrs[0], nil
}

func httpGet(t *testing.T, localPort int, url string) (string, error) {
	tr := &http.Transport{DialContext: (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("198.18.0.1"), Port: localPort}, Timeout: 8 * time.Second}).DialContext, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 15 * time.Second}).Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// TestEngineOnLinuxTUN runs the engine on a real TUN device: per-app
// routing (VPN vs direct), the DNS proxy with .ir bypass, Iranian ranges
// and UDP through the VPN.
func TestEngineOnLinuxTUN(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs iproute2")
	}
	dev, err := tun.CreateTUN("wgcsplit0", 1420)
	if err != nil {
		t.Skipf("cannot create TUN: %v", err)
	}
	defer dev.Close()
	run(t, "addr", "add", "198.18.0.1/30", "dev", "wgcsplit0")
	run(t, "link", "set", "wgcsplit0", "up")
	run(t, "route", "add", "10.99.0.0/24", "dev", "wgcsplit0")
	run(t, "route", "add", "203.0.113.0/24", "dev", "wgcsplit0")

	srv, err := awgserver.Start("127.0.0.1", awgserver.DefaultObfuscation, "10.99.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	parsed, err := config.Parse(srv.ClientConfig, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	vpn, err := awg.NewNetTunnel(ctx, parsed.WG, awg.NetTunnelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer vpn.Close()

	// "Direct" web server standing in for an Iranian site.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "direct site") }))
	defer ln.Close()
	directDNS := dnsServer(t, map[string]netip.Addr{"site.ir.": netip.MustParseAddr("203.0.113.20")})
	direct := &mapDialer{m: map[string]string{
		"tcp 203.0.113.20:80": ln.Addr().String(),
		"tcp 203.0.113.30:80": ln.Addr().String(),
		"udp 203.0.113.53:53": directDNS,
	}}
	// Fixed source ports identify the "game"; pick a fresh range per run so
	// sockets lingering from an earlier run do not collide.
	base := 20000 + int(time.Now().UnixNano()%20000)
	p1, p2, p3, p4 := base+1, base+2, base+3, base+4
	owner := &portOwner{ports: map[uint16]string{uint16(p1): "game.exe", uint16(p2): "game.exe", uint16(p3): "game.exe", uint16(p4): "game.exe"}}
	rules := &Rules{Mode: store.SplitInclude, Apps: []store.AppRule{{Kind: "name", Value: "Game.exe"}}, IranDomains: true,
		Iran: NewPrefixSet([]netip.Prefix{netip.MustParsePrefix("203.0.113.24/29")})}
	eng, err := Start(Options{
		Device: dev, MTU: 1420, DNSAddr: netip.MustParseAddr("198.18.0.2"),
		VPN: vpn.Net(), Direct: direct, Owner: owner, Rules: rules,
		DNS:  DNSConfig{VPN: Servers(netip.MustParseAddrPort("10.99.0.1:53")), Direct: Servers(netip.MustParseAddrPort("203.0.113.53:53"))},
		Logf: t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	// The selected game reaches the VPN-only server.
	body, err := httpGet(t, p1, "http://10.99.0.1/")
	if err != nil || body != awgserver.Body {
		t.Fatalf("game via VPN: %q %v", body, err)
	}
	// Another program is sent directly and cannot reach it.
	if _, err := httpGet(t, 0, "http://10.99.0.1/"); err == nil {
		t.Fatal("an unselected program reached the VPN-only server")
	}
	// DNS through the VPN.
	if a, err := lookup(t, "game.test"); err != nil || a != netip.MustParseAddr("10.99.0.1") {
		t.Fatalf("game.test = %v %v", a, err)
	}
	// .ir is resolved directly and then routed directly even for the game.
	a, err := lookup(t, "site.ir")
	if err != nil || a != netip.MustParseAddr("203.0.113.20") {
		t.Fatalf("site.ir = %v %v", a, err)
	}
	body, err = httpGet(t, p2, "http://203.0.113.20/")
	if err != nil || body != "direct site" {
		t.Fatalf("game to .ir site: %q %v", body, err)
	}
	// Iranian ranges go direct even for the game.
	body, err = httpGet(t, p3, "http://203.0.113.30/")
	if err != nil || body != "direct site" {
		t.Fatalf("game to Iranian range: %q %v", body, err)
	}
	// UDP through the VPN (echo beacon inside the tunnel).
	uc, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP("198.18.0.1"), Port: p1}, &net.UDPAddr{IP: net.ParseIP("10.99.0.1"), Port: awgserver.EchoPort})
	if err != nil {
		t.Fatal(err)
	}
	uc.SetDeadline(time.Now().Add(5 * time.Second))
	uc.Write([]byte("ping-through-split"))
	buf := make([]byte, 100)
	n, err := uc.Read(buf)
	uc.Close()
	if err != nil || string(buf[:n]) != "ping-through-split" {
		t.Fatalf("udp echo: %q %v", buf[:n], err)
	}
	// Large download through the VPN is accounted to the game.
	body, err = httpGet(t, p4, "http://10.99.0.1/big")
	if err != nil || len(body) != 2<<20 {
		t.Fatalf("big download: %d %v", len(body), err)
	}
	apps := eng.Apps()
	if apps["game.exe"].Rx < 2<<20 || apps["game.exe"].Tx == 0 {
		t.Fatalf("app stats = %+v", apps)
	}
	if _, ok := apps["other.exe"]; ok {
		t.Fatalf("direct traffic counted as VPN usage: %+v", apps)
	}
	// Exclude mode: the game goes direct, others through the VPN.
	eng.SetRules(&Rules{Mode: store.SplitExclude, Apps: rules.Apps})
	if _, err := httpGet(t, p2, "http://10.99.0.1/"); err == nil {
		t.Fatal("excluded game reached the VPN-only server")
	}
	if body, err := httpGet(t, 0, "http://10.99.0.1/"); err != nil || body != awgserver.Body {
		t.Fatalf("other program via VPN in exclude mode: %q %v", body, err)
	}
}

type pingFunc func(ip netip.Addr) error

func (f pingFunc) Ping(_ context.Context, ip netip.Addr, _ time.Duration) (time.Duration, error) {
	return 0, f(ip)
}

// TestEngineRealTraffic covers what programs notice: honest pings, one
// public port per UDP socket, and usage counted while data still flows.
func TestEngineRealTraffic(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs iproute2")
	}
	dev, err := tun.CreateTUN("wgcsplit1", 1420)
	if err != nil {
		t.Skipf("cannot create TUN: %v", err)
	}
	defer dev.Close()
	run(t, "addr", "add", "198.18.4.1/30", "dev", "wgcsplit1")
	run(t, "link", "set", "wgcsplit1", "up")
	run(t, "route", "add", "10.99.0.0/24", "dev", "wgcsplit1", "metric", "1")
	run(t, "route", "add", "203.0.113.0/24", "dev", "wgcsplit1", "metric", "1")

	srv, err := awgserver.Start("127.0.0.1", awgserver.DefaultObfuscation, "10.99.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	parsed, err := config.Parse(srv.ClientConfig, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	vpn, err := awg.NewNetTunnel(ctx, parsed.WG, awg.NetTunnelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer vpn.Close()

	var pinged sync.Map
	eng, err := Start(Options{
		Device: dev, MTU: 1420, DNSAddr: netip.MustParseAddr("198.18.4.2"),
		VPN: vpn.Dialer(), Direct: &mapDialer{}, Rules: &Rules{Mode: store.SplitOff},
		PingVPN: pingFunc(func(ip netip.Addr) error {
			pinged.Store(ip, true)
			if ip == srv.ServerAddr {
				return nil
			}
			return context.DeadlineExceeded
		}),
		Logf: t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	// Ping: answered when the server answers, silent when it does not.
	if out, err := exec.Command("ping", "-c", "1", "-W", "2", "10.99.0.1").CombinedOutput(); err != nil {
		t.Errorf("ping to a live server failed: %v\n%s", err, out)
	}
	if out, err := exec.Command("ping", "-c", "1", "-W", "1", "203.0.113.7").CombinedOutput(); err == nil {
		t.Errorf("a server that does not exist answers pings:\n%s", out)
	}
	if _, ok := pinged.Load(netip.MustParseAddr("203.0.113.7")); !ok {
		t.Error("the ping never reached the VPN")
	}

	// One UDP socket, two servers: both see the same port, and a peer the
	// program has not written to yet can reach it.
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("198.18.4.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	who := &net.UDPAddr{IP: net.ParseIP("10.99.0.1"), Port: awgserver.WhoPort}
	got := map[string]string{}
	buf := make([]byte, 100)
	for i := 0; i < 2; i++ {
		uc.WriteTo([]byte("who am I"), who)
		for len(got) < 2 {
			uc.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, from, err := uc.ReadFrom(buf)
			if err != nil {
				t.Fatalf("got only %v: %v", got, err)
			}
			got[from.String()] = string(buf[:n])
		}
	}
	if got["10.99.0.1:7772"] != "hello from another port" {
		t.Errorf("an unexpected peer did not get through: %v", got)
	}
	seen := got["10.99.0.1:7771"]
	uc.WriteTo([]byte("echo"), &net.UDPAddr{IP: net.ParseIP("10.99.0.1"), Port: awgserver.EchoPort})
	eng.mu.Lock()
	sessions := len(eng.udp)
	eng.mu.Unlock()
	if sessions != 1 {
		t.Errorf("%d outside sockets for one program socket (seen as %s)", sessions, seen)
	}

	// Usage of a connection that is still open.
	c, err := net.Dial("tcp4", "10.99.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
	if _, err := io.CopyN(io.Discard, c, 1<<20); err != nil {
		t.Fatal(err)
	}
	if rx := eng.Apps()["other"].Rx; rx < 1<<20 {
		t.Errorf("only %d bytes counted while the download runs", rx)
	}

	// Closing the engine closes the outside connections.
	eng.Close()
	eng.mu.Lock()
	left := len(eng.udp)
	eng.mu.Unlock()
	for end := time.Now().Add(3 * time.Second); (eng.Flows() > 0 || left > 0) && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		eng.mu.Lock()
		left = len(eng.udp)
		eng.mu.Unlock()
	}
	if eng.Flows() != 0 || left != 0 {
		t.Errorf("%d flows and %d UDP sockets left after closing", eng.Flows(), left)
	}
}
