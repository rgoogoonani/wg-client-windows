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

func get(t *testing.T, url string, timeout time.Duration) (string, error) {
	t.Helper()
	tr := &http.Transport{DisableKeepAlives: true, Proxy: nil}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: timeout}).Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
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
}

func TestE2ESplitTunnel(t *testing.T) {
	_, parsed := e2e(t)
	// The engine runs inside this test program, which is also the program
	// being routed; the service would send its own traffic directly.
	old := selfPID
	selfPID = 0
	t.Cleanup(func() { selfPID = old })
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
	body, err = get(t, "https://api.github.com/zen", 20*time.Second)
	if err != nil || body == "" {
		t.Fatalf("direct internet for unselected apps: %q %v", body, err)
	}
}
