//go:build windows

package firewall

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"

	"github.com/rgoogoonani/wg-client-windows/internal/udpbind"
	"github.com/rgoogoonani/wg-client-windows/internal/winnet"
)

// These tests install real WFP filters. They run in CI (administrator)
// with WGC_E2E=1.
func e2e(t *testing.T) {
	t.Helper()
	if os.Getenv("WGC_E2E") != "1" {
		t.Skip("set WGC_E2E=1 to run end-to-end tests (needs administrator)")
	}
	t.Cleanup(func() { Release(); Disable() })
}

// dnsQuery sends one DNS query for example.com to server and waits for
// an answer.
func dnsQuery(server string) error {
	c, err := net.DialTimeout("udp", server, 3*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(q); err != nil {
		return err
	}
	buf := make([]byte, 512)
	_, err = c.Read(buf)
	return err
}

// dnsQueryFrom sends the query from an unconnected UDP socket, the way
// the WireGuard bind sends its packets.
func dnsQueryFrom(server string) error {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return err
	}
	defer pc.Close()
	q := []byte{0x56, 0x78, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	_ = pc.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := pc.WriteToUDPAddrPort(q, netip.MustParseAddrPort(server)); err != nil {
		return err
	}
	buf := make([]byte, 512)
	_, _, err = pc.ReadFromUDPAddrPort(buf)
	return err
}

// bindQuery sends the query through the tunnel's own socket type (the
// default WireGuard bind: registered I/O on Windows), pinned to the
// physical interface like the tunnel pins it.
func bindQuery(t *testing.T, server string) error {
	t.Helper()
	_, _, idx, err := winnet.DefaultGateway4()
	if err != nil {
		t.Fatal(err)
	}
	b := udpbind.New()
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if bi, ok := b.(conn.BindSocketToInterface); ok {
		if err := bi.BindSocketToInterface4(idx, false); err != nil {
			t.Fatal(err)
		}
	}
	ep, err := b.ParseEndpoint(server)
	if err != nil {
		t.Fatal(err)
	}
	q := []byte{0x9a, 0xbc, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	got := make(chan error, len(fns))
	for _, fn := range fns {
		go func(fn conn.ReceiveFunc) {
			bufs := [][]byte{make([]byte, 1500)}
			sizes := make([]int, 1)
			eps := make([]conn.Endpoint, 1)
			n, err := fn(bufs, sizes, eps)
			if err == nil && n == 0 {
				err = net.ErrClosed
			}
			got <- err
		}(fn)
	}
	if err := b.Send([][]byte{q}, ep); err != nil {
		return err
	}
	select {
	case err := <-got:
		return err
	case <-time.After(3 * time.Second):
		return os.ErrDeadlineExceeded
	}
}

func otherProcessReaches(t *testing.T) bool {
	t.Helper()
	cmd := exec.Command("curl.exe", "-s", "-m", "6", "-o", "NUL", "http://1.1.1.1/")
	return cmd.Run() == nil
}

// The service's own traffic (the encrypted tunnel, its DNS queries) must
// pass every rule set; other programs must not.
func TestE2EFirewallPermitsThisProcess(t *testing.T) {
	e2e(t)
	if !otherProcessReaches(t) {
		t.Skip("no internet before the test")
	}
	if err := bindQuery(t, "1.1.1.1:53"); err != nil {
		t.Fatalf("the WireGuard socket gets no answer even without rules: %v", err)
	}
	if err := Enable(Options{BlockAll: true, AllowLAN: true, BlockIPv6: true}); err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", "1.1.1.1:80", 5*time.Second)
	if err != nil {
		t.Fatalf("kill switch blocked this process: %v", err)
	}
	c.Close()
	if err := dnsQuery("1.1.1.1:53"); err != nil {
		t.Fatalf("kill switch blocked UDP of this process: %v", err)
	}
	if err := dnsQueryFrom("1.1.1.1:53"); err != nil {
		t.Fatalf("kill switch blocked unconnected UDP of this process: %v", err)
	}
	if err := bindQuery(t, "1.1.1.1:53"); err != nil {
		t.Errorf("kill switch blocked the WireGuard socket of this process: %v", err)
	}
	if otherProcessReaches(t) {
		t.Fatal("kill switch let another program through")
	}
	Disable()

	if err := Enable(Options{RestrictDNS: true, DNSServers: []netip.Addr{netip.MustParseAddr("198.18.0.2")}, BlockIPv6: true}); err != nil {
		t.Fatal(err)
	}
	if err := dnsQuery("1.1.1.1:53"); err != nil {
		t.Fatalf("DNS restriction blocked this process: %v", err)
	}
	out, err := exec.Command("nslookup", "-timeout=3", "-retry=1", "example.com", "1.1.1.1").CombinedOutput()
	if err == nil && len(out) > 0 && containsAnswer(string(out)) {
		t.Fatalf("DNS restriction let another program query 1.1.1.1:\n%s", out)
	}
	if !otherProcessReaches(t) {
		t.Fatal("DNS restriction blocked other traffic of another program")
	}
}

// Between two tunnels the kill switch's rules stay; servers announced later
// pass them.
func TestE2EFirewallHold(t *testing.T) {
	e2e(t)
	if !otherProcessReaches(t) {
		t.Skip("no internet before the test")
	}
	tunnel := Options{TunLUIDs: []uint64{1}, BlockAll: true, AllowLAN: true, RestrictDNS: true, DNSServers: []netip.Addr{netip.MustParseAddr("10.0.0.1")}, BlockIPv6: true}
	hold := Options{BlockAll: true, AllowLAN: true}
	step := func(what string, open bool) {
		t.Helper()
		if err := dnsQuery("1.1.1.1:53"); err != nil {
			t.Fatalf("%s: this process is blocked: %v", what, err)
		}
		if otherProcessReaches(t) != open {
			t.Fatalf("%s: other programs reach the internet: %v, want %v", what, !open, open)
		}
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(Enable(tunnel))
	check(Hold(hold))
	step("tunnel", false)
	Disable()
	step("no tunnel, held", false)
	check(PermitServer(netip.MustParseAddrPort("1.1.1.1:80")))
	step("server permitted", true)
	check(Enable(Options{RestrictDNS: true, DNSServers: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}))
	step("tunnel without a kill switch", true)
	Disable()
	Release()
	step("released", true)
	check(Hold(hold))
	step("held without a tunnel before", false)
	Release()
	step("released again", true)
}

// The rules must be right each time, also while the Go runtime moves
// memory around: a kill switch once blocked its own tunnel now and then.
func TestE2EFirewallRulesAreStable(t *testing.T) {
	e2e(t)
	if err := dnsQuery("1.1.1.1:53"); err != nil {
		t.Skipf("no internet before the test: %v", err)
	}
	stop := make(chan struct{})
	defer close(stop)
	for range 2 {
		go func() {
			for {
				select {
				case <-stop:
					return
				default:
					runtime.GC()
				}
			}
		}()
	}
	var grow func(n int) int
	grow = func(n int) int {
		var pad [512]byte
		if n == 0 {
			return int(pad[0])
		}
		return grow(n-1) + int(pad[n%512])
	}
	for i := range 25 {
		errs := make(chan error)
		go func() { // a new stack each time, grown so that it shrinks again
			grow(200)
			errs <- Enable(Options{TunLUIDs: []uint64{1}, BlockAll: true, AllowLAN: i%2 == 0, RestrictDNS: true, DNSServers: []netip.Addr{netip.MustParseAddr("10.0.0.1")}})
		}()
		if err := <-errs; err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
		if err := dnsQuery("1.1.1.1:53"); err != nil {
			t.Fatalf("round %d: the kill switch blocks its own process: %v", i, err)
		}
	}
}

func containsAnswer(out string) bool {
	// nslookup prints the answer's addresses after the server's.
	n := 0
	for i := 0; i+8 <= len(out); i++ {
		if out[i:i+8] == "Address:" || (i+10 <= len(out) && out[i:i+10] == "Addresses:") {
			n++
		}
	}
	return n >= 2
}
