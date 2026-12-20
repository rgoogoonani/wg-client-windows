//go:build windows

package firewall

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"
)

// These tests install real WFP filters. They run in CI (administrator)
// with WGC_E2E=1.
func e2e(t *testing.T) {
	t.Helper()
	if os.Getenv("WGC_E2E") != "1" {
		t.Skip("set WGC_E2E=1 to run end-to-end tests (needs administrator)")
	}
	t.Cleanup(Disable)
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
