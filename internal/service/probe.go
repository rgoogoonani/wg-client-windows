package service

import (
	"context"
	"errors"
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
	// ErrorCode is a stable identifier of Error the UI translates.
	ErrorCode string `json:"errorCode,omitempty"`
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
	watch := gameping.StartStopwatch()
	if err := do(); err != nil {
		return ProbeResult{Error: err.Error(), Kind: "real"}
	}
	r := ProbeResult{OK: true, LatencyMs: int(watch.Elapsed() / time.Millisecond), Kind: "real"}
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

// OVPNProbeSlots is how many OpenVPN test connections run at a time (on
// Windows each needs a spare adapter, see ovpn.TestAdapterNames).
const OVPNProbeSlots = 2

// ovpnProbeTimeout bounds starting an OpenVPN test connection.
const ovpnProbeTimeout = 30 * time.Second

// startOVPNProbe starts an OpenVPN test connection for a profile and waits
// until it is up. release closes it.
func (c *Core) startOVPNProbe(ctx context.Context, id string, p *config.Parsed) (conn tunnel.Conn, release func(), err error) {
	if c.opts.ProbeOVPN == nil {
		return nil, nil, errConnectFirst
	}
	sec, err := c.Store.Secret(id)
	if err != nil {
		return nil, nil, err
	}
	prof, err := c.Store.Get(id)
	if err != nil {
		return nil, nil, err
	}
	select {
	case c.ovpnProbes <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	free := func() { <-c.ovpnProbes }
	sctx, cancel := context.WithTimeout(ctx, ovpnProbeTimeout)
	defer cancel()
	logf := func(format string, args ...any) { c.Log.Logf("test %q: "+format, append([]any{prof.Name}, args...)...) }
	conn, err = c.opts.ProbeOVPN(sctx, &tunnel.Request{ProfileID: id, Name: prof.Name, Parsed: p, Secret: sec, Logf: logf})
	if err != nil {
		free()
		return nil, nil, err
	}
	if err := waitUp(sctx, conn); err != nil {
		conn.Close()
		free()
		return nil, nil, err
	}
	return conn, func() { conn.Close(); free() }, nil
}

// waitUp waits for an OpenVPN connection to be established.
func waitUp(ctx context.Context, conn tunnel.Conn) error {
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for !conn.Snapshot().Up {
		select {
		case <-conn.Done():
			if err := conn.Err(); err != nil {
				return err
			}
			return tunnel.Errorf(tunnel.CodeTunnelFailed, "OpenVPN stopped")
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return tunnel.Errorf(tunnel.CodeNoHandshake, "the server did not answer")
			}
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

// probeOVPNConn measures an OpenVPN profile through a test connection.
func (c *Core) probeOVPNConn(ctx context.Context, id string, p *config.Parsed) ProbeResult {
	conn, release, err := c.startOVPNProbe(ctx, id, p)
	if err != nil {
		return ProbeResult{Error: err.Error(), ErrorCode: tunnel.ErrorCode(err), Kind: "real"}
	}
	defer release()
	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return probeThrough(pctx, conn.DialContext, gameping.ProberFor(conn), nil)
}

// probeOVPN only connects to the TCP servers of a profile (when OpenVPN
// test connections are not available).
func probeOVPN(ctx context.Context, ov *config.OVPNConfig) ProbeResult {
	var lastErr error
	for _, r := range ov.Remotes {
		if r.Proto != "tcp" {
			continue
		}
		watch := gameping.StartStopwatch()
		d := net.Dialer{Timeout: 5 * time.Second}
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(r.Host, strconv.Itoa(int(r.Port))))
		if err != nil {
			lastErr = err
			continue
		}
		c.Close()
		return ProbeResult{OK: true, LatencyMs: int(watch.Elapsed() / time.Millisecond), Kind: "tcp"}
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
	// OpenVPN tests wait for their own slots (startOVPNProbe) and do not
	// hold these.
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
			conn, active := c.Manager.ActiveConn()
			live := conn != nil && active == id && c.Manager.Status().State == tunnel.StateConnected
			if live || p.WG != nil || c.opts.ProbeOVPN == nil {
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()
			}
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
			switch {
			case live:
				pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
				r = probeThrough(pctx, conn.DialContext, gameping.ProberFor(conn), nil)
				cancel()
			case p.WG != nil:
				r = probeAWG(ctx, p.WG)
			case c.opts.ProbeOVPN != nil:
				r = c.probeOVPNConn(ctx, id, p)
			default:
				r = probeOVPN(ctx, p.OVPN)
			}
			if ctx.Err() != nil {
				return // cancelled: the result says nothing about the profile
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
