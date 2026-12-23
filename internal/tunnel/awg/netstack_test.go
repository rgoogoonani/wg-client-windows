package awg

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/serverdns"
	"github.com/rgoogoonani/wg-client-windows/internal/testutil/awgserver"
)

// TestNetTunnelEndToEnd runs a real AmneziaWG handshake with obfuscation
// against an in-process server and fetches HTTP through the tunnel.
func TestNetTunnelEndToEnd(t *testing.T) {
	srv, err := awgserver.Start("127.0.0.1", awgserver.DefaultObfuscation, "10.99.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	parsed, err := config.Parse(srv.ClientConfig, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, srv.ClientConfig)
	}
	if parsed.Protocol != config.ProtoAmneziaWG {
		t.Fatal("expected AmneziaWG")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tun, err := NewNetTunnel(ctx, parsed.WG, NetTunnelOptions{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()

	client := &http.Client{Transport: &http.Transport{DialContext: tun.DialContext}, Timeout: 15 * time.Second}
	resp, err := client.Get("http://" + hostPort(srv.ServerAddr, 80) + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != awgserver.Body {
		t.Fatalf("body = %q", body)
	}
	// Download something bigger to exercise counters.
	resp, err = client.Get("http://" + hostPort(srv.ServerAddr, 80) + "/big")
	if err != nil {
		t.Fatal(err)
	}
	n, _ := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if n != 2<<20 {
		t.Fatalf("downloaded %d bytes", n)
	}
	snap := tun.Snapshot()
	if snap.LastHandshake.IsZero() || snap.Rx < 2<<20 || snap.Tx == 0 {
		t.Fatalf("snapshot = %+v", snap)
	}
	if snap.LocalIP != "10.99.0.2" {
		t.Fatalf("local ip = %s", snap.LocalIP)
	}
	if err := tun.Refresh(); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	tun.Close()
	select {
	case <-tun.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done not closed after Close")
	}
}

// TestMismatchedObfuscationFails makes sure a wrong H1 means no handshake,
// i.e. the obfuscation parameters really are applied.
func TestMismatchedObfuscationFails(t *testing.T) {
	srv, err := awgserver.Start("127.0.0.1", awgserver.DefaultObfuscation, "10.99.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	parsed, err := config.Parse(srv.ClientConfig, nil)
	if err != nil {
		t.Fatal(err)
	}
	parsed.WG.Interface.H1 = "999"
	tun, err := NewNetTunnel(context.Background(), parsed.WG, NetTunnelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := tun.DialContext(ctx, "tcp", net.JoinHostPort(srv.ServerAddr.String(), "80"))
	if err == nil {
		c.Close()
		t.Fatal("connection succeeded with wrong obfuscation headers")
	}
	if !tun.Snapshot().LastHandshake.IsZero() {
		t.Fatal("handshake must not succeed")
	}
}

func TestParseIpcGet(t *testing.T) {
	s := "private_key=aa\npublic_key=bb\nrx_bytes=10\ntx_bytes=5\nlast_handshake_time_sec=100\nlast_handshake_time_nsec=5\npublic_key=cc\nrx_bytes=1\ntx_bytes=2\nlast_handshake_time_sec=200\nlast_handshake_time_nsec=0\nerrno=0\n"
	st := ParseIpcGet(s)
	if st.Rx != 11 || st.Tx != 7 || st.LastHandshake.Unix() != 200 {
		t.Fatalf("%+v", st)
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestNextAddr(t *testing.T) {
	list := []netip.Addr{mustAddr("192.0.2.1"), mustAddr("192.0.2.2")}
	for cur, want := range map[string]string{"192.0.2.1": "192.0.2.2", "192.0.2.2": "192.0.2.1", "192.0.2.9": "192.0.2.1"} {
		if got := nextAddr(list, mustAddr(cur)); got != mustAddr(want) {
			t.Errorf("after %s: %s", cur, got)
		}
	}
	if got := nextAddr(list[:1], list[0]); got != list[0] {
		t.Errorf("a single address stays: %s", got)
	}
}

// A stuck tunnel (its server's first address is dead) recovers with
// Refresh: next address, new sockets, new handshake without any traffic.
func TestRefreshMovesToNextAddress(t *testing.T) {
	// 127.0.0.1 counts as a hijacked answer: use the computer's address.
	var host netip.Addr
	ifaddrs, _ := net.InterfaceAddrs()
	for _, a := range ifaddrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() {
			host = p.Addr()
		}
	}
	if !host.IsValid() {
		t.Skip("this computer has no IPv4 network")
	}
	srv, err := awgserver.Start(host.String(), awgserver.DefaultObfuscation, "10.99.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	old := serverdns.Default
	defer func() { serverdns.Default = old }()
	serverdns.Default = &serverdns.Resolver{System: func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{mustAddr("198.51.100.1"), host}, nil
	}}
	text := strings.Replace(srv.ClientConfig, srv.Endpoint.String(), "vpn.test:"+strconv.Itoa(int(srv.Endpoint.Port())), 1)
	parsed, err := config.Parse(text, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rebound := 0
	tun, err := NewNetTunnel(ctx, parsed.WG, NetTunnelOptions{Logf: t.Logf, Rebound: func(conn.Bind) { rebound++ }})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	if err := tun.Refresh(); err != nil {
		t.Fatal(err)
	}
	if rebound != 1 {
		t.Errorf("new sockets were pinned %d times", rebound)
	}
	for end := time.Now().Add(8 * time.Second); tun.Snapshot().LastHandshake.IsZero(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no handshake after Refresh")
		}
	}
}
