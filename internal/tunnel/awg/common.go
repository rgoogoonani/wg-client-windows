// Package awg implements AmneziaWG / WireGuard tunnels on top of
// amneziawg-go.
package awg

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// bogusPrefixes are answers returned by DNS hijacking on filtered networks
// (e.g. 10.10.34.0/24 in Iran) or that can never be a VPN server.
var bogusPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.10.34.0/24"),
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
}

func isBogus(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range bogusPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// DoHServers are DNS-over-HTTPS JSON endpoints addressed by IP so they work
// even when the system DNS is broken or poisoned.
var DoHServers = []string{
	"https://1.1.1.1/dns-query",
	"https://8.8.8.8/resolve",
	"https://9.9.9.9:5053/dns-query",
}

// HTTPClientForDoH is used for DNS-over-HTTPS lookups. It can be replaced to
// bind lookups to the physical network interface.
var HTTPClientForDoH = &http.Client{
	Timeout: 6 * time.Second,
	Transport: &http.Transport{
		Proxy:               nil,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 5 * time.Second,
	},
}

func pickAddr(addrs []netip.Addr) (netip.Addr, bool) {
	var v6 netip.Addr
	for _, a := range addrs {
		a = a.Unmap()
		if isBogus(a) {
			continue
		}
		if a.Is4() {
			return a, true
		}
		if !v6.IsValid() {
			v6 = a
		}
	}
	return v6, v6.IsValid()
}

func dohLookup(ctx context.Context, client *http.Client, server, host string) (netip.Addr, error) {
	for _, typ := range []string{"A", "AAAA"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server+"?name="+host+"&type="+typ, nil)
		if err != nil {
			return netip.Addr{}, err
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, err := client.Do(req)
		if err != nil {
			return netip.Addr{}, err
		}
		var body struct {
			Answer []struct {
				Type int    `json:"type"`
				Data string `json:"data"`
			} `json:"Answer"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&body)
		resp.Body.Close()
		if err != nil {
			return netip.Addr{}, err
		}
		var addrs []netip.Addr
		for _, a := range body.Answer {
			if a.Type == 1 || a.Type == 28 {
				if ip, err := netip.ParseAddr(a.Data); err == nil {
					addrs = append(addrs, ip)
				}
			}
		}
		if a, ok := pickAddr(addrs); ok {
			return a, nil
		}
	}
	return netip.Addr{}, errors.New("no address")
}

// Resolve resolves a VPN server host name. The system resolver is tried
// first; if it fails or returns a hijacked answer, DNS-over-HTTPS is used.
func Resolve(ctx context.Context, host string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return a.Unmap(), nil
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	addrs, err := net.DefaultResolver.LookupNetIP(cctx, "ip", host)
	cancel()
	if err == nil {
		if a, ok := pickAddr(addrs); ok {
			return a, nil
		}
	}
	for _, s := range DoHServers {
		if ctx.Err() != nil {
			break
		}
		if a, derr := dohLookup(ctx, HTTPClientForDoH, s, host); derr == nil {
			return a, nil
		}
	}
	if err == nil {
		err = errors.New("the server name resolved to a blocked address")
	}
	return netip.Addr{}, tunnel.Errorf(tunnel.CodeResolveFailed, "cannot find the server %q: %v", host, err)
}

// ResolveVia resolves a host using DNS-over-HTTPS through the given client
// first (used when the system resolver is routed into a broken tunnel), then
// the system resolver.
func ResolveVia(ctx context.Context, host string, client *http.Client) (netip.Addr, error) {
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return a.Unmap(), nil
	}
	for _, s := range DoHServers {
		if ctx.Err() != nil {
			break
		}
		if a, err := dohLookup(ctx, client, s, host); err == nil {
			return a, nil
		}
	}
	return Resolve(ctx, host)
}

// ResolvePeers resolves all peer endpoints of a config.
func ResolvePeers(ctx context.Context, cfg *config.WGConfig) (map[int]netip.AddrPort, error) {
	out := map[int]netip.AddrPort{}
	for i, p := range cfg.Peers {
		if p.Endpoint.IsEmpty() {
			continue
		}
		a, err := Resolve(ctx, p.Endpoint.Host)
		if err != nil {
			return nil, err
		}
		out[i] = netip.AddrPortFrom(a, p.Endpoint.Port)
	}
	return out, nil
}

// DeviceStats parses the output of a UAPI get operation.
type DeviceStats struct {
	Rx, Tx        uint64
	LastHandshake time.Time
}

// ParseIpcGet extracts counters from a UAPI "get" response.
func ParseIpcGet(s string) DeviceStats {
	var st DeviceStats
	var sec, nsec int64
	flush := func() {
		if sec > 0 {
			t := time.Unix(sec, nsec)
			if t.After(st.LastHandshake) {
				st.LastHandshake = t
			}
		}
		sec, nsec = 0, 0
	}
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			flush()
		case "rx_bytes":
			n, _ := strconv.ParseUint(v, 10, 64)
			st.Rx += n
		case "tx_bytes":
			n, _ := strconv.ParseUint(v, 10, 64)
			st.Tx += n
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	flush()
	return st
}

// NewLogger adapts amneziawg-go logging to a printf style function.
func NewLogger(logf func(string, ...any), verbose bool) *device.Logger {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	l := &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf:   func(f string, a ...any) { logf("awg: "+f, a...) },
	}
	if verbose {
		l.Verbosef = func(f string, a ...any) { logf("awg: "+f, a...) }
	}
	return l
}

// endpointsChanged reports whether re-resolving produced new addresses.
func endpointsChanged(a, b map[int]netip.AddrPort) bool {
	if len(a) != len(b) {
		return true
	}
	for k, v := range a {
		if b[k] != v {
			return true
		}
	}
	return false
}

// endpointUAPI renders a UAPI fragment updating only peer endpoints.
func endpointUAPI(cfg *config.WGConfig, resolved map[int]netip.AddrPort) string {
	var b strings.Builder
	for i, p := range cfg.Peers {
		ap, ok := resolved[i]
		if !ok {
			continue
		}
		fmt.Fprintf(&b, "public_key=%s\nupdate_only=true\nendpoint=%s\n", p.PublicKey.Hex(), ap.String())
	}
	return b.String()
}
