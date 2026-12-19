//go:build windows

package awg

import (
	"context"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/split"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// OpenVPNSplitMTU is the capture adapter MTU in front of OpenVPN (fits
// inside a typical 1500 byte OpenVPN tunnel with room to spare).
const OpenVPNSplitMTU = 1400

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
		conn, err := d.OpenVPN.Connect(ctx, req)
		if err != nil || !NeedsSplit(req) {
			return conn, err
		}
		sd, ok := conn.(interface{ SplitDialer() split.Dialer })
		var dialer split.Dialer
		if ok {
			dialer = sd.SplitDialer()
		}
		if dialer == nil {
			conn.Close()
			return nil, tunnel.Fatalf(tunnel.CodeTunnelFailed, "per-app routing is not available for this OpenVPN connection")
		}
		st, err := StartSplitWith(req, conn, dialer, nil, OpenVPNSplitMTU)
		if err != nil {
			conn.Close()
			return nil, err
		}
		return st, nil
	}
	if NeedsSplit(req) {
		return StartSplitTunnel(ctx, req)
	}
	return StartFullTunnel(ctx, req)
}
