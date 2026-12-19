package service

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
	"github.com/rgoogoonani/wg-client-windows/internal/monitor"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel/awg"
)

// ProbeResult is the outcome of testing one profile ("test all").
type ProbeResult struct {
	ID        string    `json:"id"`
	At        time.Time `json:"at"`
	OK        bool      `json:"ok"`
	LatencyMs int       `json:"latencyMs,omitempty"`
	Error     string    `json:"error,omitempty"`
	// Kind is "real" (request through the tunnel) or "tcp" (TCP connect to
	// the server only, used for OpenVPN profiles that are not connected).
	Kind string `json:"kind"`
	// Quality is ping / jitter / loss to the internet through the tunnel.
	Quality *gameping.Result `json:"quality,omitempty"`
	// Server is ping / jitter / loss from this computer to the VPN server
	// outside the tunnel, with its color on the user's scale.
	Server      *gameping.Result `json:"server,omitempty"`
	ServerLevel *monitor.Level   `json:"serverLevel,omitempty"`
}

// ProbeURL is fetched through each tunnel under test.
var ProbeURL = "http://cp.cloudflare.com/generate_204"

// ProbeAfterUp is set on Windows to keep probe sockets on the physical
// network while another tunnel is active.
var ProbeAfterUp func(b conn.Bind)

// probeThrough measures a working tunnel: one warm request, one timed
// request and ping quality.
func probeThrough(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), prober gameping.Prober, handshake func() bool) ProbeResult {
	tr := &http.Transport{DialContext: dial}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 8 * time.Second}
	do := func() error {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ProbeURL, nil)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		return nil
	}
	if err := do(); err != nil {
		if handshake != nil && !handshake() {
			return ProbeResult{Error: "server did not answer (no handshake)", Kind: "real"}
		}
		return ProbeResult{Error: "connected but no internet through the server", Kind: "real"}
	}
	start := time.Now()
	if err := do(); err != nil {
		return ProbeResult{Error: err.Error(), Kind: "real"}
	}
	r := ProbeResult{OK: true, LatencyMs: int(time.Since(start) / time.Millisecond), Kind: "real"}
	if prober != nil {
		q := gameping.MeasureRegion(ctx, prober, gameping.Region{ID: "internet", Targets: InternetTargets}, gameping.Options{MaxTargets: 1})
		r.Quality = &q
	}
	return r
}

func probeAWG(ctx context.Context, wg *config.WGConfig) ProbeResult {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	t, err := awg.NewNetTunnel(ctx, wg, awg.NetTunnelOptions{AfterUp: ProbeAfterUp})
	if err != nil {
		return ProbeResult{Error: err.Error(), Kind: "real"}
	}
	defer t.Close()
	return probeThrough(ctx, t.DialContext, gameping.NetstackProber{Net: t.Net()}, func() bool { return !t.Snapshot().LastHandshake.IsZero() })
}

func probeOVPN(ctx context.Context, ov *config.OVPNConfig) ProbeResult {
	var lastErr error
	for _, r := range ov.Remotes {
		if r.Proto != "tcp" {
			continue
		}
		start := time.Now()
		d := net.Dialer{Timeout: 5 * time.Second}
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(r.Host, strconv.Itoa(int(r.Port))))
		if err != nil {
			lastErr = err
			continue
		}
		c.Close()
		return ProbeResult{OK: true, LatencyMs: int(time.Since(start) / time.Millisecond), Kind: "tcp"}
	}
	if lastErr != nil {
		return ProbeResult{Error: lastErr.Error(), Kind: "tcp"}
	}
	return ProbeResult{Error: "unsupported", Kind: "tcp"}
}

// probeServer measures the line from this computer to the VPN server
// outside the tunnel.
func (c *Core) probeServer(ctx context.Context, p *config.Parsed) (*gameping.Result, *monitor.Level) {
	t, ok := serverTarget(p)
	if !ok {
		return nil, nil
	}
	r := gameping.MeasureTarget(ctx, bypass(c), t, gameping.Options{})
	if !r.OK {
		return &r, nil
	}
	lvl := max(monitor.PingScale.Level(r.Ms), monitor.JitterScale.Level(r.JitterMs), monitor.LossScale.Level(r.LossPct))
	return &r, &lvl
}

// runProbes tests profiles concurrently and reports each result. The active
// profile is measured through the live connection (a second tunnel with
// the same key would disturb it).
func (c *Core) runProbes(ctx context.Context, ids []string, report func(ProbeResult)) {
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, id := range ids {
		parsed, err := c.parsedProfile(id)
		if err != nil {
			report(ProbeResult{ID: id, At: time.Now().UTC(), Error: err.Error()})
			continue
		}
		wg.Add(1)
		go func(id string, p *config.Parsed) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			var (
				r      ProbeResult
				server *gameping.Result
				level  *monitor.Level
				swg    sync.WaitGroup
			)
			swg.Add(1)
			go func() {
				defer swg.Done()
				server, level = c.probeServer(ctx, p)
			}()
			conn, active := c.Manager.ActiveConn()
			switch {
			case conn != nil && active == id && c.Manager.Status().State == tunnel.StateConnected:
				pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
				r = probeThrough(pctx, conn.DialContext, gameping.ProberFor(conn), nil)
				cancel()
			case p.WG != nil:
				r = probeAWG(ctx, p.WG)
			default:
				r = probeOVPN(ctx, p.OVPN)
			}
			swg.Wait()
			r.ID, r.At = id, time.Now().UTC()
			r.Server, r.ServerLevel = server, level
			c.quality.put(r)
			report(r)
		}(id, parsed)
	}
	wg.Wait()
}
