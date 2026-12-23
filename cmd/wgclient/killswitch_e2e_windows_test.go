//go:build windows

package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/firewall"
	"github.com/rgoogoonani/wg-client-windows/internal/stats"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
	"github.com/rgoogoonani/wg-client-windows/internal/testutil/awgserver"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
	"github.com/rgoogoonani/wg-client-windows/internal/winnet"
)

// curl reports whether another program reaches the internet.
func curl() bool {
	return exec.Command("curl.exe", "-s", "-m", "6", "-o", "NUL", "http://1.1.1.1/").Run() == nil
}

func waitState(t *testing.T, m *tunnel.Manager, want tunnel.State, timeout time.Duration) tunnel.Status {
	t.Helper()
	for end := time.Now().Add(timeout); ; time.Sleep(200 * time.Millisecond) {
		s := m.Status()
		if s.State == want {
			return s
		}
		if time.Now().After(end) {
			t.Fatalf("state is %s, want %s: %+v", s.State, want, s)
		}
	}
}

// With the kill switch on, a VPN that is lost for good leaves the internet
// closed, whatever happens to its adapter and routes, until the user
// disconnects. This runs the service's own parts with real adapters.
func TestE2EKillSwitchHolds(t *testing.T) {
	if os.Getenv("WGC_E2E") != "1" {
		t.Skip("set WGC_E2E=1 to run end-to-end tests (needs administrator and wintun.dll)")
	}
	if !curl() {
		t.Skip("no internet before the test")
	}
	_, local, _, err := winnet.DefaultGateway4()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := awgserver.Start(local.String(), awgserver.DefaultObfuscation, "10.99.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	dir := t.TempDir()
	profiles, err := store.Open(dir, store.NopProtector{})
	if err != nil {
		t.Fatal(err)
	}
	settings, err := store.OpenSettings(dir)
	if err != nil {
		t.Fatal(err)
	}
	usage, err := stats.NewRecorder(dir + `\stats`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := settings.Update(func(s *store.Settings) {
		s.KillSwitch = true
		s.Split = store.SplitTunnel{Mode: store.SplitOff}
	}); err != nil {
		t.Fatal(err)
	}
	add := func(name, text string) string {
		t.Helper()
		parsed, err := config.Parse(text, nil)
		if err != nil {
			t.Fatal(err)
		}
		p, err := profiles.Add(name, parsed)
		if err != nil {
			t.Fatal(err)
		}
		return p.ID
	}
	good := add("good", srv.ClientConfig)
	gone := add("gone", strings.Replace(srv.ClientConfig, srv.Endpoint.String(), "vpn.invalid:51820", 1))

	driver, _ := newWindowsDriver(dir)
	m := &tunnel.Manager{Store: profiles, Settings: settings, Stats: usage, Driver: driver, Guard: guard, Logf: t.Logf}
	m.Start()
	t.Cleanup(func() { m.Close(); firewall.Release(); firewall.Disable() })

	if err := m.Connect(good); err != nil {
		t.Fatal(err)
	}
	waitState(t, m, tunnel.StateConnected, 60*time.Second)
	if curl() {
		// The test server has no way to the internet, so this would be a
		// leak around the tunnel.
		t.Fatal("traffic leaves around the tunnel")
	}

	// The next profile cannot connect: there is no tunnel at all.
	if err := m.Connect(gone); err != nil {
		t.Fatal(err)
	}
	s := waitState(t, m, tunnel.StateError, 90*time.Second)
	if !s.Blocked || s.ErrorCode != tunnel.CodeResolveFailed {
		t.Errorf("status = %+v", s)
	}
	if curl() {
		t.Fatal("the internet is open although the kill switch is on")
	}

	// The service gets through and can go back to the good one.
	if err := m.Connect(good); err != nil {
		t.Fatal(err)
	}
	waitState(t, m, tunnel.StateConnected, 60*time.Second)

	m.Disconnect()
	for end := time.Now().Add(20 * time.Second); !curl(); time.Sleep(time.Second) {
		if time.Now().After(end) {
			t.Fatal("no internet after disconnecting")
		}
	}
}
