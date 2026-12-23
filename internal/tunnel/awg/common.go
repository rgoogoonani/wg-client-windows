// Package awg implements AmneziaWG / WireGuard tunnels on top of
// amneziawg-go.
package awg

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/serverdns"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// Resolve finds a VPN server's address (IPv4 preferred). It also works
// while a tunnel that lost its server owns the computer's DNS.
func Resolve(ctx context.Context, host string) (netip.Addr, error) {
	addrs, err := serverdns.Default.Lookup(ctx, host)
	if err != nil {
		return netip.Addr{}, tunnel.Errorf(tunnel.CodeResolveFailed, "cannot find the server %q: %v", host, err)
	}
	return addrs[0], nil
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

// refreshEndpoints gets a stuck device going again: it looks the servers up
// once more, moves on to a server's next address when it has several, opens
// new sockets (the old ones may hang on a network that is gone; rebound
// runs right after) and starts new handshakes.
func refreshEndpoints(ctx context.Context, dev *device.Device, cfg *config.WGConfig, current map[int]netip.AddrPort, rebound func()) (map[int]netip.AddrPort, error) {
	next := map[int]netip.AddrPort{}
	changed := false
	var lookupErr error
	for i, p := range cfg.Peers {
		if p.Endpoint.IsEmpty() {
			continue
		}
		addrs, err := serverdns.Default.Lookup(ctx, p.Endpoint.Host)
		if err != nil {
			lookupErr = tunnel.Errorf(tunnel.CodeResolveFailed, "cannot find the server %q: %v", p.Endpoint.Host, err)
			next[i] = current[i]
			continue
		}
		next[i] = netip.AddrPortFrom(nextAddr(addrs, current[i].Addr()), p.Endpoint.Port)
		changed = changed || next[i] != current[i]
	}
	if changed {
		if err := dev.IpcSet(endpointUAPI(cfg, next)); err != nil {
			return current, err
		}
	}
	if err := dev.BindUpdate(); err != nil {
		return next, fmt.Errorf("opening new sockets: %w", err)
	}
	if rebound != nil {
		rebound()
	}
	for _, p := range cfg.Peers {
		if peer := dev.LookupPeer(device.NoisePublicKey(p.PublicKey)); peer != nil && !p.Endpoint.IsEmpty() {
			// The server may have forgotten the current keys. This also
			// allows a new handshake right after an unanswered one.
			peer.ExpireCurrentKeypairs()
			_ = peer.SendHandshakeInitiation(false)
		}
	}
	return next, lookupErr
}

// nextAddr picks the address after cur, or the first one.
func nextAddr(addrs []netip.Addr, cur netip.Addr) netip.Addr {
	for i, a := range addrs {
		if a == cur {
			return addrs[(i+1)%len(addrs)]
		}
	}
	return addrs[0]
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
