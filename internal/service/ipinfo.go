package service

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// TraceURL returns the public IP and country of the caller.
var TraceURL = "https://www.cloudflare.com/cdn-cgi/trace"

// CloudflareTrace looks up the public IP and country as seen through the
// tunnel and measures the round trip time of a request on a warm
// connection (a good approximation of the VPN latency).
func CloudflareTrace(ctx context.Context, c tunnel.Conn) (ip, country string, latency time.Duration, err error) {
	tr := &http.Transport{DialContext: c.DialContext, MaxIdleConns: 1, IdleConnTimeout: 10 * time.Second}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	get := func() (map[string]string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, TraceURL, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		out := map[string]string{}
		sc := bufio.NewScanner(io.LimitReader(resp.Body, 8192))
		for sc.Scan() {
			if k, v, ok := strings.Cut(sc.Text(), "="); ok {
				out[k] = v
			}
		}
		return out, nil
	}
	m, err := get()
	if err != nil {
		return "", "", 0, err
	}
	watch := gameping.StartStopwatch()
	if _, err := get(); err == nil {
		latency = watch.Elapsed()
	}
	ip, country = m["ip"], m["loc"]
	if ip == "" {
		return "", "", 0, errors.New("unexpected trace response")
	}
	return ip, country, latency, nil
}
