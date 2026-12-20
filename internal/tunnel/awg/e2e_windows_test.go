//go:build windows

package awg

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
	"github.com/rgoogoonani/wg-client-windows/internal/testutil/awgserver"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
	"github.com/rgoogoonani/wg-client-windows/internal/winnet"
)

// These tests create real adapters, routes and firewall rules. They run in
// CI (administrator, wintun.dll installed) with WGC_E2E=1.
func e2e(t *testing.T) (*awgserver.Server, *config.Parsed) {
	t.Helper()
	if os.Getenv("WGC_E2E") != "1" {
		t.Skip("set WGC_E2E=1 to run end-to-end tests (needs administrator and wintun.dll)")
	}
	warmUpDriver(t)
	_, local, _, err := winnet.DefaultGateway4()
	if err != nil || !local.IsValid() {
		t.Fatalf("no physical IPv4 address: %v", err)
	}
	srv, err := awgserver.Start(local.String(), awgserver.DefaultObfuscation, "10.99.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	parsed, err := config.Parse(srv.ClientConfig, nil)
	if err != nil {
		t.Fatal(err)
	}
	return srv, parsed
}

var driverWarm sync.Once

// warmUpDriver creates one adapter before the first test: installing the
// Wintun driver on a fresh machine can take the network away for a few
// seconds, which must not be blamed on a tunnel.
func warmUpDriver(t *testing.T) {
	driverWarm.Do(func() {
		start := time.Now()
		nt, err := createWintun("Green Ping Client warm-up", 1280)
		if err != nil {
			t.Logf("warm-up adapter: %v", err)
			return
		}
		nt.Close()
		for time.Since(start) < time.Minute {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_, err = net.DefaultResolver.LookupNetIP(ctx, "ip4", "api.github.com")
			cancel()
			if err == nil {
				break
			}
			time.Sleep(time.Second)
		}
		t.Logf("driver warm-up took %v (name resolution: %v)", time.Since(start).Round(time.Second), err)
	})
}

func get(t *testing.T, url string, timeout time.Duration) (string, error) {
	t.Helper()
	return getAt(t, url, netip.Addr{}, timeout)
}

// getAt fetches url, connecting to ip when it is valid (the name is
// still used for TLS).
func getAt(t *testing.T, url string, ip netip.Addr, timeout time.Duration) (string, error) {
	t.Helper()
	tr := &http.Transport{DisableKeepAlives: true, Proxy: nil}
	if ip.IsValid() {
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			var d net.Dialer
			return d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
	}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: timeout}).Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// lookupAfterTunnel resolves a public name right after another test's
// tunnel went away. Name resolution must work again at once; if it does
// not, the routes and DNS servers are logged and the time it takes to
// recover is reported.
func lookupAfterTunnel(t *testing.T, name string) []netip.Addr {
	t.Helper()
	start := time.Now()
	for try := 0; ; try++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", name)
		cancel()
		if err == nil && len(ips) > 0 {
			if try > 0 {
				t.Errorf("resolving %s worked again only after %v", name, time.Since(start).Round(time.Second))
			}
			return ips
		}
		if try == 0 {
			t.Logf("resolving %s: %v", name, err)
			logRoutes(t.Logf)
			goRes := &net.Resolver{PreferGo: true}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			ips, gerr := goRes.LookupNetIP(ctx, "ip4", name)
			cancel()
			t.Logf("Go resolver (DNS servers queried directly): %v %v", ips, gerr)
			ctx, cancel = context.WithTimeout(context.Background(), 6*time.Second)
			checkDial(ctx, t.Logf, "direct", plainDialer{})
			cancel()
		}
		if time.Since(start) > 40*time.Second {
			t.Fatalf("resolving %s still fails after %v: %v", name, time.Since(start).Round(time.Second), err)
		}
		time.Sleep(time.Second)
	}
}

func waitHandshake(t *testing.T, c tunnel.Conn) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if !c.Snapshot().LastHandshake.IsZero() {
			return
		}
		// Traffic triggers the handshake.
		d := net.Dialer{Timeout: 300 * time.Millisecond}
		if cn, err := d.Dial("tcp", "10.99.0.1:80"); err == nil {
			cn.Close()
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("no handshake")
}

func TestE2EFullTunnel(t *testing.T) {
	srv, parsed := e2e(t)
	settings := store.DefaultSettings()
	settings.Split = store.SplitTunnel{Mode: store.SplitOff}
	req := &tunnel.Request{ProfileID: "e2e", Name: "e2e", Parsed: parsed, Settings: settings, Logf: t.Logf}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ft, err := StartFullTunnel(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	defer ft.Close()
	waitHandshake(t, ft)
	body, err := get(t, "http://10.99.0.1/", 15*time.Second)
	if err != nil || body != awgserver.Body {
		t.Fatalf("through the full tunnel: %q %v", body, err)
	}
	body, err = get(t, "http://10.99.0.1/big", 60*time.Second)
	if err != nil || len(body) != 2<<20 {
		t.Fatalf("download: %d %v", len(body), err)
	}
	if s := ft.Snapshot(); s.Rx < 2<<20 {
		t.Fatalf("snapshot rx = %d", s.Rx)
	}
	// ICMP sourced from the tunnel address (strong host model).
	p := gameping.ProberFor(ft)
	r := gameping.MeasureTarget(ctx, p, gameping.Target{Host: "10.99.0.1", ICMP: true}, gameping.Options{})
	if !r.OK || r.Method != gameping.MethodICMP {
		t.Fatalf("ICMP through the tunnel: %+v", r)
	}
	// A refused connection still measures the round trip.
	r = gameping.MeasureTarget(ctx, p, gameping.Target{Host: "10.99.0.1", TCPPorts: []int{81}}, gameping.Options{})
	t.Logf("refused TCP through the tunnel: %+v", r)
	_ = srv

	// Disconnecting gives the computer its own DNS back at once.
	ft.Close()
	lookupAfterTunnel(t, "api.github.com")
}

func TestE2ESplitTunnel(t *testing.T) {
	_, parsed := e2e(t)
	// The engine runs inside this test program, which is also the program
	// being routed; the service would send its own traffic directly.
	old := selfPID
	selfPID = 0
	t.Cleanup(func() { selfPID = old })
	// The test server's DNS only knows game.test and the capture adapter
	// sends every query through the VPN, so look up the public host first.
	pub := lookupAfterTunnel(t, "api.github.com")
	exe, _ := os.Executable()
	self := strings.ToLower(filepath.Base(exe))
	settings := store.DefaultSettings()
	settings.Split = store.SplitTunnel{Mode: store.SplitInclude, Apps: []store.AppRule{{Kind: "name", Value: self}}, BypassIranDomains: true}
	req := &tunnel.Request{ProfileID: "e2e", Name: "e2e", Parsed: parsed, Settings: settings, Logf: t.Logf}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	st, err := StartSplitTunnel(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	waitHandshake(t, st)

	// This test program is selected: it reaches the VPN-only server.
	body, err := get(t, "http://10.99.0.1/", 15*time.Second)
	if err != nil || body != awgserver.Body {
		t.Fatalf("selected app through the VPN: %q %v", body, err)
	}
	// The system resolver goes through the capture adapter's DNS.
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", "game.test")
	if err != nil || len(addrs) == 0 || addrs[0] != netip.MustParseAddr("10.99.0.1") {
		t.Fatalf("DNS through the VPN: %v %v", addrs, err)
	}
	apps := st.Snapshot().Apps
	if apps[self].Rx == 0 {
		t.Fatalf("per-app usage missing: %+v", apps)
	}

	// Now only another program is selected: this one goes direct.
	req.Settings.Split.Apps = []store.AppRule{{Kind: "name", Value: "someothergame.exe"}}
	st.SetRules(req)
	if _, err := get(t, "http://10.99.0.1/", 5*time.Second); err == nil {
		t.Fatal("unselected app reached the VPN-only server")
	}
	body, err = getAt(t, "https://api.github.com/zen", pub[0], 20*time.Second)
	if err != nil || body == "" {
		t.Fatalf("direct internet for unselected apps: %q %v", body, err)
	}
}
