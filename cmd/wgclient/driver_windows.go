//go:build windows

package main

import (
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel/awg"
)

func newWindowsDriver(dataDir string) tunnel.Driver {
	return &awg.WindowsDriver{OpenVPN: newOpenVPNDriver(dataDir)}
}

// newOpenVPNDriver is replaced when OpenVPN support is built in.
var newOpenVPNDriver = func(dataDir string) tunnel.Driver { return nil }
