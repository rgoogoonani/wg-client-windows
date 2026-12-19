//go:build windows

package awg

import (
	"context"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// WindowsDriver chooses the tunnel type for each request.
type WindowsDriver struct {
	// OpenVPN handles OpenVPN profiles (nil: unsupported).
	OpenVPN tunnel.Driver
}

// Connect implements tunnel.Driver.
func (d *WindowsDriver) Connect(ctx context.Context, req *tunnel.Request) (tunnel.Conn, error) {
	if req.Parsed.Protocol == config.ProtoOpenVPN {
		if d.OpenVPN == nil {
			return nil, tunnel.Fatalf(tunnel.CodeOpenVPNMissing, "OpenVPN support is not installed")
		}
		return d.OpenVPN.Connect(ctx, req)
	}
	if NeedsSplit(req) {
		return StartSplitTunnel(ctx, req)
	}
	return StartFullTunnel(ctx, req)
}
