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
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel/awg"
)

// ProbeResult is the outcome of testing one profile.
type ProbeResult struct {
	ID        string `json:"id"`
	OK        bool   `json:"ok"`
	LatencyMs int    `json:"latencyMs,omitempty"`
	Error     string `json:"error,omitempty"`
	// Kind is "real" (request through the tunnel) or "tcp" (TCP connect to
	// the server only, used for OpenVPN).
	Kind string `json:"kind"`
}

// ProbeURL is fetched through each tunnel under test.
var ProbeURL = "http://cp.cloudflare.com/generate_204"

// ProbeAfterUp is set on Windows to keep probe sockets on the physical
// network while another tunnel is active.
var ProbeAfterUp func(b conn.Bind)

func probeAWG(ctx context.Context, wg *config.WGConfig) ProbeResult {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	t, err := awg.NewNetTunnel(ctx, wg, awg.NetTunnelOptions{AfterUp: ProbeAfterUp})
	if err != nil {
		return ProbeResult{Error: err.Error(), Kind: "real"}
	}
	defer t.Close()
	tr := &http.Transport{DialContext: t.DialContext, DisableKeepAlives: false}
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
		if t.Snapshot().LastHandshake.IsZero() {
			return ProbeResult{Error: "server did not answer (no handshake)", Kind: "real"}
		}
		return ProbeResult{Error: "connected but no internet through the server", Kind: "real"}
	}
	start := time.Now()
	if err := do(); err != nil {
		return ProbeResult{Error: err.Error(), Kind: "real"}
	}
	return ProbeResult{OK: true, LatencyMs: int(time.Since(start) / time.Millisecond), Kind: "real"}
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

// runProbes tests profiles concurrently and reports each result.
func (c *Core) runProbes(ctx context.Context, ids []string, report func(ProbeResult)) {
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, id := range ids {
		sec, err := c.Store.Secret(id)
		if err != nil {
			report(ProbeResult{ID: id, Error: err.Error()})
			continue
		}
		parsed, err := config.Parse(sec.Text, nil)
		if err != nil {
			report(ProbeResult{ID: id, Error: err.Error()})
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
			var r ProbeResult
			if p.WG != nil {
				r = probeAWG(ctx, p.WG)
			} else {
				r = probeOVPN(ctx, p.OVPN)
			}
			r.ID = id
			report(r)
		}(id, parsed)
	}
	wg.Wait()
}
