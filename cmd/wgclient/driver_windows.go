//go:build windows

package main

import (
	"os"
	"path/filepath"

	"github.com/rgoogoonani/wg-client-windows/internal/firewall"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel/awg"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel/ovpn"
)

// newWindowsDriver returns the service's driver and the OpenVPN driver
// within it (which also runs test connections).
func newWindowsDriver(dataDir string) (tunnel.Driver, *ovpn.Driver) {
	ov := newOpenVPNDriver(dataDir)
	return &awg.WindowsDriver{OpenVPN: ov}, ov
}

func appDir() string {
	if exe, err := os.Executable(); err == nil {
		return filepath.Dir(exe)
	}
	return "."
}

// newOpenVPNDriver uses the openvpn.exe installed next to Green Ping Client (or the
// official OpenVPN installation). Temporary configs live in the service's
// private data folder. That openvpn.exe may pass any firewall rule set, so
// test connections work while another tunnel's kill switch is on.
func newOpenVPNDriver(dataDir string) *ovpn.Driver {
	dir := appDir()
	if exe, err := ovpn.FindOpenVPN(dir); err == nil {
		firewall.AlwaysPermit = []string{exe}
	}
	return ovpn.NewWindowsDriver(dir, filepath.Join(dataDir, "openvpn"), nil)
}
