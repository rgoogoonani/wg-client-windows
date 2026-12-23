// Package serverdns finds the addresses of VPN servers, also while a VPN
// owns the computer's DNS: a tunnel that lost its server cannot resolve the
// server's name through itself, so names are asked over the physical
// network too, and the last known addresses are kept as a last resort.
package serverdns

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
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

func usable(addrs []netip.Addr) []netip.Addr {
	var v4, v6 []netip.Addr
next:
	for _, a := range addrs {
		a = a.Unmap()
		for _, p := range bogusPrefixes {
			if p.Contains(a) {
				continue next
			}
		}
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	return append(v4, v6...) // IPv4 first: tunnels keep their sockets on it
}

// DoHServers are DNS-over-HTTPS JSON endpoints addressed by IP, so they
// work when the system DNS is broken or poisoned.
var DoHServers = []string{
	"https://1.1.1.1/dns-query",
	"https://8.8.8.8/resolve",
	"https://9.9.9.9:5053/dns-query",
}

// DialFunc opens a connection.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Resolver looks up VPN servers. The zero value uses the system resolver
// and DNS-over-HTTPS.
type Resolver struct {
	// System replaces the system resolver (tests).
	System func(ctx context.Context, host string) ([]netip.Addr, error)
	// Dial connects over the physical network whatever VPN is active, and
	// Servers returns that network's own DNS servers (both nil: only the
	// system's routes are available).
	Dial    DialFunc
	Servers func() []netip.AddrPort
	// DoH replaces DoHServers when not nil.
	DoH []string

	mu   sync.Mutex
	last map[string][]netip.Addr
}

// Default is used by the tunnels.
var Default = &Resolver{}

// Timing knobs (variables so tests can shorten them).
var (
	// systemHeadStart lets the system resolver (hosts file, the user's own
	// DNS setup) answer before the others are asked.
	systemHeadStart = 1200 * time.Millisecond
	dohHeadStart    = 1500 * time.Millisecond
	lookupTimeout   = 12 * time.Second
)

// Lookup returns the addresses of host, IPv4 first.
func (r *Resolver) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	host = strings.Trim(host, "[]")
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()

	type answer struct {
		addrs []netip.Addr
		err   error
	}
	ways := []struct {
		after time.Duration
		ask   func(context.Context, string) ([]netip.Addr, error)
	}{
		{0, r.system},
		{systemHeadStart, r.direct},
		{systemHeadStart + dohHeadStart, r.doh},
	}
	results := make(chan answer, len(ways))
	// failed lets the next way start as soon as an earlier one gave up.
	failed := make([]chan struct{}, len(ways)+1)
	for i := range failed {
		failed[i] = make(chan struct{})
	}
	close(failed[0])
	for i, w := range ways {
		go func() {
			defer close(failed[i+1])
			t := time.NewTimer(w.after)
			defer t.Stop()
			select {
			case <-failed[i]:
			case <-t.C:
			case <-ctx.Done():
				results <- answer{err: ctx.Err()}
				return
			}
			addrs, err := w.ask(ctx, host)
			if addrs = usable(addrs); err == nil && len(addrs) == 0 {
				err = errors.New("the name resolved to a blocked address")
			}
			results <- answer{addrs, err}
		}()
	}
	var first error
	for range ways {
		a := <-results
		if a.err == nil {
			r.mu.Lock()
			if r.last == nil {
				r.last = map[string][]netip.Addr{}
			}
			r.last[host] = a.addrs
			r.mu.Unlock()
			return a.addrs, nil
		}
		if first == nil || errors.Is(first, errNoPhysical) {
			first = a.err
		}
	}
	r.mu.Lock()
	last := r.last[host]
	r.mu.Unlock()
	if len(last) > 0 {
		return last, nil
	}
	return nil, first
}

func (r *Resolver) system(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	if r.System != nil {
		return r.System(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

var errNoPhysical = errors.New("no DNS server of the physical network is known")

// direct asks the physical network's DNS servers over that network.
func (r *Resolver) direct(ctx context.Context, host string) ([]netip.Addr, error) {
	if r.Dial == nil || r.Servers == nil {
		return nil, errNoPhysical
	}
	err := error(errNoPhysical)
	for _, s := range r.Servers() {
		res := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return r.Dial(ctx, network, s.String())
		}}
		cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		// The dot keeps the computer's search domains out of it.
		addrs, lerr := res.LookupNetIP(cctx, "ip", strings.TrimSuffix(host, ".")+".")
		cancel()
		if lerr == nil && len(usable(addrs)) > 0 {
			return addrs, nil
		}
		if err = lerr; err == nil {
			err = errors.New("the name resolved to a blocked address")
		}
	}
	return nil, err
}

// doh asks public DNS-over-HTTPS servers, all at once.
func (r *Resolver) doh(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}
	if r.Dial != nil {
		tr.DialContext = r.Dial
	}
	client := &http.Client{Transport: tr}
	type answer struct {
		addrs []netip.Addr
		err   error
	}
	servers := r.DoH
	if servers == nil {
		servers = DoHServers
	}
	results := make(chan answer, len(servers))
	for _, s := range servers {
		go func() {
			addrs, err := dohLookup(ctx, client, s, host)
			results <- answer{addrs, err}
		}()
	}
	err := errors.New("no DNS-over-HTTPS server")
	for range servers {
		a := <-results
		if a.err == nil {
			return a.addrs, nil
		}
		err = a.err
	}
	return nil, err
}

func dohLookup(ctx context.Context, client *http.Client, server, host string) ([]netip.Addr, error) {
	for _, typ := range []string{"A", "AAAA"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server+"?name="+url.QueryEscape(host)+"&type="+typ, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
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
			return nil, err
		}
		var addrs []netip.Addr
		for _, a := range body.Answer {
			if a.Type == 1 || a.Type == 28 {
				if ip, err := netip.ParseAddr(a.Data); err == nil {
					addrs = append(addrs, ip)
				}
			}
		}
		if addrs = usable(addrs); len(addrs) > 0 {
			return addrs, nil
		}
	}
	return nil, errors.New("no address")
}
