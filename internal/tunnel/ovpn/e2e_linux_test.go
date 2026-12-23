//go:build linux

package ovpn

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
	"github.com/rgoogoonani/wg-client-windows/internal/testutil/ovpnserver"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

func realDriver(t *testing.T) *Driver {
	exe, err := exec.LookPath("openvpn")
	if err != nil {
		t.Skip("needs openvpn")
	}
	return &Driver{Exe: exe, WorkDir: t.TempDir()}
}

func httpThrough(t *testing.T, conn tunnel.Conn, url string) string {
	t.Helper()
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{DialContext: conn.DialContext, DisableKeepAlives: true},
	}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func waitUp(t *testing.T, conn tunnel.Conn) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !conn.Snapshot().Up {
		select {
		case <-conn.Done():
			t.Fatalf("connection ended: %v", conn.Err())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("not connected: %+v", conn.Snapshot())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// tunDevices lists the names of the TUN devices in this network namespace.
func tunDevices(t *testing.T) map[string]bool {
	out, _ := exec.Command("ip", "-o", "link", "show", "type", "tun").CombinedOutput()
	names := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		// "22: wgcsplit0: <POINTOPOINT,...>"
		if f := strings.Fields(line); len(f) > 1 {
			names[strings.TrimSuffix(strings.SplitN(f[1], "@", 2)[0], ":")] = true
		}
	}
	return names
}

// leftBehind returns the devices in after that were not in before. Other
// test packages running at the same time may add and remove their own.
func leftBehind(before, after map[string]bool) []string {
	var out []string
	for n := range after {
		if !before[n] {
			out = append(out, n)
		}
	}
	return out
}

func TestE2EOpenVPNCertificateAndLogin(t *testing.T) {
	for _, proto := range []string{"udp", "tcp"} {
		t.Run(proto, func(t *testing.T) {
			srv := ovpnserver.Start(t, ovpnserver.Options{Proto: proto, Auth: true})
			d := realDriver(t)
			rec := &recorder{}
			d.Platform = func(ctx context.Context, req *tunnel.Request) (Platform, error) { return rec, nil }
			before := tunDevices(t)
			req := newRequest(t, srv.ClientConfig(true), store.Secret{Username: srv.User, Password: srv.Password})
			conn, err := d.Connect(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			waitUp(t, conn)
			snap := conn.Snapshot()
			if !strings.HasPrefix(snap.LocalIP, strings.TrimSuffix(srv.Gateway, "1")) {
				t.Fatalf("local ip %q, server %s", snap.LocalIP, srv.Gateway)
			}
			if got := httpThrough(t, conn, "http://"+srv.Gateway+":8080/"); got != ovpnserver.Body {
				t.Fatalf("body %q", got)
			}
			ups, _ := rec.state()
			if len(ups) != 1 || !strings.HasPrefix(ups[0].Dev, "tun") || ups[0].LocalIP.String() != snap.LocalIP ||
				ups[0].Remote.String() != srv.Host+":1194" || ups[0].RedirectGateway {
				t.Fatalf("up info %+v", ups)
			}
			if n := len(httpThrough(t, conn, "http://"+srv.Gateway+":8080/big")); n != 256<<10 {
				t.Fatalf("big body %d bytes", n)
			}
			deadline := time.Now().Add(5 * time.Second)
			for conn.Snapshot().Rx < 256<<10 {
				if time.Now().After(deadline) {
					t.Fatalf("byte counters not updated: %+v", conn.Snapshot())
				}
				time.Sleep(100 * time.Millisecond)
			}
			// Probes sourced from the tunnel address reach the server.
			c := conn.(*Conn)
			dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: c.TunnelAddr().AsSlice()}, Timeout: 5 * time.Second}
			tc, err := dialer.Dial("tcp", srv.Gateway+":8080")
			if err != nil {
				t.Fatalf("dial from tunnel address: %v", err)
			}
			tc.Close()

			// Reconnect inside OpenVPN.
			if err := conn.Refresh(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(500 * time.Millisecond)
			waitUp(t, conn)
			if got := httpThrough(t, conn, "http://"+srv.Gateway+":8080/"); got != ovpnserver.Body {
				t.Fatalf("body after refresh %q", got)
			}

			start := time.Now()
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if el := time.Since(start); el > 5*time.Second {
				t.Fatalf("close took %v (process had to be killed)", el)
			}
			if err := conn.Err(); err != nil {
				t.Fatalf("clean close reported %v", err)
			}
			if _, closed := rec.state(); closed != 1 {
				t.Fatalf("platform closed %d times", closed)
			}
			if left := leftBehind(before, tunDevices(t)); len(left) > 0 {
				t.Fatalf("tun device left behind: %v", left)
			}
		})
	}
}

func TestE2EOpenVPNWrongPassword(t *testing.T) {
	srv := ovpnserver.Start(t, ovpnserver.Options{Auth: true})
	d := realDriver(t)
	req := newRequest(t, srv.ClientConfig(true), store.Secret{Username: srv.User, Password: "wrong"})
	conn, err := d.Connect(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case <-conn.Done():
	case <-time.After(30 * time.Second):
		t.Fatalf("still running: %+v", conn.Snapshot())
	}
	if code := tunnel.ErrorCode(conn.Err()); code != tunnel.CodeAuthFailed || !tunnel.IsFatal(conn.Err()) {
		t.Fatalf("err = %v (code %q)", conn.Err(), code)
	}
}

func TestE2EOpenVPNCertificateOnly(t *testing.T) {
	srv := ovpnserver.Start(t, ovpnserver.Options{})
	d := realDriver(t)
	conn, err := d.Connect(context.Background(), newRequest(t, srv.ClientConfig(false), store.Secret{}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	waitUp(t, conn)
	if got := httpThrough(t, conn, "http://"+srv.Gateway+":8080/"); got != ovpnserver.Body {
		t.Fatalf("body %q", got)
	}
}

// Split mode on Windows starts OpenVPN with route-noexec and reaches the
// VPN by binding sockets to its adapter; check OpenVPN still reports the
// adapter and the VPN gateway in that mode.
func TestE2EOpenVPNRouteNoExec(t *testing.T) {
	srv := ovpnserver.Start(t, ovpnserver.Options{Push: []string{
		"redirect-gateway def1", "dhcp-option DNS 10.98.0.53", "block-outside-dns",
	}})
	d := realDriver(t)
	rec := &recorder{lines: []string{"route-noexec", "route 0.0.0.0 0.0.0.0 vpn_gateway 9000"}}
	d.Platform = func(ctx context.Context, req *tunnel.Request) (Platform, error) { return rec, nil }
	conn, err := d.Connect(context.Background(), newRequest(t, srv.ClientConfig(false), store.Secret{}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	waitUp(t, conn)
	ups, _ := rec.state()
	if len(ups) != 1 || ups[0].Dev == "" || ups[0].RouteGateway.String() != srv.Gateway ||
		!ups[0].RedirectGateway || fmt.Sprint(ups[0].DNS) != "[10.98.0.53]" {
		t.Fatalf("up info %+v (gateway %s)", ups, srv.Gateway)
	}
	dev := ups[0].Dev
	dialer := &net.Dialer{Timeout: 5 * time.Second, Control: func(network, address string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) { serr = unix.BindToDevice(int(fd), dev) })
		if err != nil {
			return err
		}
		return serr
	}}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: dialer.DialContext}}
	resp, err := client.Get("http://" + srv.Gateway + ":8080/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != ovpnserver.Body {
		t.Fatalf("body %q", b)
	}
}

// A test connection (Probe) runs without touching the computer's routes
// or DNS even when the server pushes a default gateway, and reaches the
// VPN through sockets bound to it.
func TestE2EOpenVPNProbe(t *testing.T) {
	srv := ovpnserver.Start(t, ovpnserver.Options{Push: []string{
		"redirect-gateway def1", "dhcp-option DNS {gateway}", "block-outside-dns",
	}})
	d := realDriver(t)
	routesBefore := ipRoutes(t)
	conn, err := d.Probe(context.Background(), newRequest(t, srv.ClientConfig(false), store.Secret{}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	waitUp(t, conn)
	info := conn.Info()
	if info.RedirectGateway || info.RouteGateway.String() != srv.Gateway || info.Dev == "" {
		t.Fatalf("up info %+v (gateway %s)", info, srv.Gateway)
	}
	for _, r := range ipRoutes(t) {
		if strings.Contains(r, info.Dev) && !strings.Contains(r, "proto kernel") {
			t.Fatalf("route added through the test connection: %q\nbefore: %q", r, routesBefore)
		}
	}
	if got := httpThrough(t, conn, "http://"+srv.Gateway+":8080/"); got != ovpnserver.Body {
		t.Fatalf("body %q", got)
	}
	// The prober the service uses binds to the tunnel too.
	p := gameping.ProberFor(conn)
	if p == nil {
		t.Fatal("no prober for the test connection")
	}
	// Names are found through the VPN, not with the computer's DNS.
	if got := httpThrough(t, conn, "http://"+ovpnserver.InsideName+":8080/"); got != ovpnserver.Body {
		t.Fatalf("by name: body %q", got)
	}
	if ips, err := p.Resolve(context.Background(), ovpnserver.InsideName); err != nil || len(ips) != 1 || ips[0].String() != srv.Gateway {
		t.Fatalf("the prober finds %v, %v", ips, err)
	}
	ap := netip.MustParseAddrPort(srv.Gateway + ":8080")
	if _, err := p.Connect(context.Background(), ap, 3*time.Second); err != nil {
		t.Fatalf("connect through the prober: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Connect(context.Background(), ap, time.Second); err == nil {
		t.Fatal("prober still reaches the VPN after Close")
	}
}

func ipRoutes(t *testing.T) []string {
	t.Helper()
	out, err := exec.Command("ip", "-4", "route", "show", "table", "all").CombinedOutput()
	if err != nil {
		t.Fatalf("ip route: %v %s", err, out)
	}
	return strings.Split(strings.TrimSpace(string(out)), "\n")
}

// A server that only knows an old cipher refuses OpenVPN's defaults. That
// is neither a wrong password nor the end of the connection.
func TestE2EOpenVPNOldCipher(t *testing.T) {
	t.Parallel()
	srv := ovpnserver.Start(t, ovpnserver.Options{Auth: true, Extra: []string{"data-ciphers AES-256-CBC", "cipher AES-256-CBC"}})
	d := realDriver(t)
	conn, err := d.Connect(context.Background(), newRequest(t, srv.ClientConfig(true), store.Secret{Username: srv.User, Password: srv.Password}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	waitUp(t, conn)
	if got := httpThrough(t, conn, "http://"+srv.Gateway+":8080/"); got != ovpnserver.Body {
		t.Fatalf("body %q", got)
	}
}

// The same with a wrong password still says so.
func TestE2EOpenVPNOldCipherWrongPassword(t *testing.T) {
	t.Parallel()
	srv := ovpnserver.Start(t, ovpnserver.Options{Auth: true, Extra: []string{"data-ciphers AES-256-CBC", "cipher AES-256-CBC"}})
	d := realDriver(t)
	conn, err := d.Connect(context.Background(), newRequest(t, srv.ClientConfig(true), store.Secret{Username: srv.User, Password: "wrong"}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case <-conn.Done():
	case <-time.After(40 * time.Second):
		t.Fatal("still running")
	}
	if code := tunnel.ErrorCode(conn.Err()); code != tunnel.CodeAuthFailed {
		t.Fatalf("err = %v (code %q)", conn.Err(), code)
	}
}

// A server name with a dead address first: the next one is tried soon.
func TestE2EOpenVPNSecondAddress(t *testing.T) {
	t.Parallel()
	srv := ovpnserver.Start(t, ovpnserver.Options{Proto: "tcp"})
	d := realDriver(t)
	d.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.9"), netip.MustParseAddr(srv.Host)}, nil
	}
	rec := &recorder{}
	d.Platform = func(ctx context.Context, req *tunnel.Request) (Platform, error) { return rec, nil }
	text := strings.Replace(srv.ClientConfig(false), "remote "+srv.Host, "remote vpn.example.com", 1)
	conn, err := d.Connect(context.Background(), newRequest(t, text, store.Secret{}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	waitUp(t, conn)
	if ups, _ := rec.state(); ups[0].Remote.Addr().String() != srv.Host {
		t.Fatalf("connected to %v", ups[0].Remote)
	}
	// After a restart the good address comes first.
	if err := conn.Refresh(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	waitUp(t, conn)
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if last := rec.server[len(rec.server)-1]; len(rec.server) != 3 || last.Addr().String() != srv.Host {
		t.Errorf("addresses tried: %v", rec.server)
	}
}

// Servers may hand out a session token instead of checking the password
// every time. When it runs out, the login is simply used again.
func TestE2EOpenVPNSessionTokenExpires(t *testing.T) {
	t.Parallel()
	srv := ovpnserver.Start(t, ovpnserver.Options{Auth: true, Extra: []string{"hand-window 3", "auth-gen-token 4", "reneg-sec 6"}})
	d := realDriver(t)
	rec := &recorder{}
	d.Platform = func(ctx context.Context, req *tunnel.Request) (Platform, error) { return rec, nil }
	conn, err := d.Connect(context.Background(), newRequest(t, srv.ClientConfig(true), store.Secret{Username: srv.User, Password: srv.Password}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline := time.Now().Add(45 * time.Second)
	for {
		ups, _ := rec.state()
		if len(ups) >= 2 {
			break
		}
		select {
		case <-conn.Done():
			t.Fatalf("connection ended: %v", conn.Err())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the token never ran out")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if got := httpThrough(t, conn, "http://"+srv.Gateway+":8080/"); got != ovpnserver.Body {
		t.Fatalf("body %q", got)
	}
}
