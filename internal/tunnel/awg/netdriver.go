package awg

import (
	"context"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// NetDriver connects AmneziaWG / WireGuard profiles in user space only.
// Nothing is routed through it by the operating system; it is used by the
// development service on non-Windows systems and by tests, where clients
// reach the VPN through Conn.DialContext.
type NetDriver struct {
	Options NetTunnelOptions
}

// Connect implements tunnel.Driver.
func (d *NetDriver) Connect(ctx context.Context, req *tunnel.Request) (tunnel.Conn, error) {
	if req.Parsed != nil && req.Parsed.Protocol == config.ProtoOpenVPN {
		return nil, tunnel.Fatalf(tunnel.CodeOpenVPNMissing, "OpenVPN is not available here")
	}
	if req.Parsed == nil || req.Parsed.WG == nil {
		return nil, tunnel.Fatalf(tunnel.CodeConfigInvalid, "this driver only supports AmneziaWG and WireGuard")
	}
	opts := d.Options
	if opts.Logf == nil {
		opts.Logf = req.Logf
	}
	return NewNetTunnel(ctx, req.Parsed.WG, opts)
}
