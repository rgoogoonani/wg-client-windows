package gameping_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
	"github.com/rgoogoonani/wg-client-windows/internal/testutil/awgserver"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel/awg"
)

// TestThroughTunnel measures a real AmneziaWG tunnel: ICMP, TCP, a refused
// TCP port, a UDP beacon and DNS through the tunnel.
func TestThroughTunnel(t *testing.T) {
	srv, err := awgserver.Start("127.0.0.1", awgserver.DefaultObfuscation, "10.99.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	parsed, err := config.Parse(srv.ClientConfig, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tun, err := awg.NewNetTunnel(ctx, parsed.WG, awg.NetTunnelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	p := gameping.NetstackProber{Net: tun.Net()}

	r := gameping.MeasureTarget(ctx, p, gameping.Target{Host: "game.test", ICMP: true}, gameping.Options{})
	if !r.OK || r.Method != gameping.MethodICMP || r.Received != 5 || r.IP != "10.99.0.1" {
		t.Fatalf("icmp through tunnel: %+v", r)
	}
	r = gameping.MeasureTarget(ctx, p, gameping.Target{Host: "10.99.0.1", TCPPorts: []int{80}}, gameping.Options{})
	if !r.OK || r.Method != gameping.MethodTCP || r.TCPRefused || r.Received != 3 {
		t.Fatalf("tcp through tunnel: %+v", r)
	}
	r = gameping.MeasureTarget(ctx, p, gameping.Target{Host: "10.99.0.1", TCPPorts: []int{81}}, gameping.Options{})
	if !r.OK || !r.TCPRefused {
		t.Fatalf("refused through tunnel: %+v", r)
	}
	r = gameping.MeasureTarget(ctx, p, gameping.Target{Host: "10.99.0.1", UDPEcho: awgserver.EchoPort}, gameping.Options{})
	if !r.OK || r.Method != gameping.MethodUDP || r.Received != 5 {
		t.Fatalf("udp echo through tunnel: %+v", r)
	}
	r = gameping.MeasureTarget(ctx, p, gameping.Target{Host: "missing.test", ICMP: true}, gameping.Options{})
	if r.OK || !strings.Contains(r.Error, "cannot resolve") {
		t.Fatalf("missing name: %+v", r)
	}
}
