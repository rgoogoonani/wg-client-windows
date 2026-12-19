//go:build windows

package main

import (
	"os"
	"path/filepath"

	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel/awg"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel/ovpn"
)

func newWindowsDriver(dataDir string) tunnel.Driver {
	return &awg.WindowsDriver{OpenVPN: newOpenVPNDriver(dataDir)}
}

// newOpenVPNDriver uses the openvpn.exe installed next to WG Client (or the
// official OpenVPN installation). Temporary configs live in the service's
// private data folder.
func newOpenVPNDriver(dataDir string) tunnel.Driver {
	appDir := "."
	if exe, err := os.Executable(); err == nil {
		appDir = filepath.Dir(exe)
	}
	return ovpn.NewWindowsDriver(appDir, filepath.Join(dataDir, "openvpn"), nil)
}
