package service

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// download fetches lists and subscriptions through the VPN when one is
// connected, and directly when that fails: some of the addresses are
// blocked without a VPN, others (inside Iran) only answer without one.
// With a split tunnel the service's own connections go directly, so it has
// to ask for the VPN.
type download struct {
	manager *tunnel.Manager
	direct  http.RoundTripper
}

// vpnDialTimeout leaves enough time for the direct way after it.
var vpnDialTimeout = 6 * time.Second

// newHTTPClient returns the client for all of the service's downloads.
func (c *Core) newHTTPClient() *http.Client {
	return &http.Client{Timeout: 40 * time.Second, Transport: &download{
		manager: c.Manager,
		direct: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
			IdleConnTimeout:       10 * time.Second,
			ForceAttemptHTTP2:     true,
		},
	}}
}

// RoundTrip implements http.RoundTripper.
func (d *download) RoundTrip(req *http.Request) (*http.Response, error) {
	if conn, _ := d.manager.ActiveConn(); conn != nil && d.manager.Status().State == tunnel.StateConnected && req.Body == nil {
		vpn := &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				ctx, cancel := context.WithTimeout(ctx, vpnDialTimeout)
				defer cancel()
				return conn.DialContext(ctx, network, addr)
			},
			TLSHandshakeTimeout:   6 * time.Second,
			ResponseHeaderTimeout: 8 * time.Second,
			DisableKeepAlives:     true,
			ForceAttemptHTTP2:     true,
		}
		if resp, err := vpn.RoundTrip(req.Clone(req.Context())); err == nil && resp.StatusCode < 400 {
			return resp, nil
		} else if err == nil {
			resp.Body.Close()
		}
	}
	return d.direct.RoundTrip(req)
}
