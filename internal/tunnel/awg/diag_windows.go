//go:build windows

package awg

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/rgoogoonani/wg-client-windows/internal/split"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// The service log is all we see of a user's computer, so a few seconds
// after a tunnel comes up it records how traffic is routed and whether
// it flows. Each check is short and the whole report is about ten lines.

// diagDelay is how long after "up" the report is written.
var diagDelay = 8 * time.Second

func ifaceName(luid winipcfg.LUID) string {
	row, err := luid.Interface()
	if err != nil {
		return fmt.Sprintf("luid %x", uint64(luid))
	}
	return fmt.Sprintf("%q #%d %s", row.Alias(), row.InterfaceIndex, operStatus(row.OperStatus))
}

func operStatus(s winipcfg.IfOperStatus) string {
	if s == winipcfg.IfOperStatusUp {
		return "up"
	}
	return "down"
}

// logRoutes lists the IPv4 routes that decide where internet traffic goes
// (default routes and the capture adapter's halves) and the DNS servers of
// their interfaces.
func logRoutes(logf func(string, ...any)) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		logf("diag: reading routes failed: %v", err)
		return
	}
	var routes []string
	ifaces := map[winipcfg.LUID]bool{}
	for i := range rows {
		r := &rows[i]
		bits := r.DestinationPrefix.PrefixLength
		if bits > 1 {
			continue
		}
		metric := r.Metric
		if ip, err := r.InterfaceLUID.IPInterface(windows.AF_INET); err == nil {
			metric += ip.Metric
		}
		routes = append(routes, fmt.Sprintf("%s via %s on %s metric %d", r.DestinationPrefix.Prefix(), r.NextHop.Addr(), ifaceName(r.InterfaceLUID), metric))
		ifaces[r.InterfaceLUID] = true
	}
	sort.Strings(routes)
	logf("diag: routes: %s", strings.Join(routes, "; "))
	var dns []string
	for luid := range ifaces {
		servers, err := luid.DNS()
		if err != nil {
			continue
		}
		var list []string
		for _, s := range servers {
			list = append(list, s.String())
		}
		dns = append(dns, fmt.Sprintf("%s [%s]", ifaceName(luid), strings.Join(list, " ")))
	}
	sort.Strings(dns)
	logf("diag: DNS servers: %s", strings.Join(dns, "; "))
}

// logAddresses lists an interface's IPv4 addresses and whether Windows
// accepted them (an address still being checked or found duplicate
// cannot be used).
func logAddresses(logf func(string, ...any), label string, luid winipcfg.LUID) {
	rows, err := winipcfg.GetUnicastIPAddressTable(windows.AF_INET)
	if err != nil {
		return
	}
	var out []string
	for i := range rows {
		if rows[i].InterfaceLUID != luid {
			continue
		}
		state := "ok"
		if rows[i].DadState != winipcfg.DadStatePreferred {
			state = fmt.Sprintf("state %d", rows[i].DadState)
		}
		out = append(out, fmt.Sprintf("%s/%d %s", rows[i].Address.Addr(), rows[i].OnLinkPrefixLength, state))
	}
	logf("diag: %s addresses: %s", label, strings.Join(out, ", "))
}

// checkDial reports whether a dialer reaches a well known address.
func checkDial(ctx context.Context, logf func(string, ...any), label string, d split.Dialer) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", "1.1.1.1:443")
	if err != nil {
		logf("diag: %s: tcp 1.1.1.1:443 failed after %v: %v", label, time.Since(start).Round(time.Millisecond), err)
		return
	}
	c.Close()
	logf("diag: %s: tcp 1.1.1.1:443 ok in %v", label, time.Since(start).Round(time.Millisecond))
}

// checkResolver looks up a name with the system resolver (Windows sends the
// query to the DNS servers it picks, as for any program).
func checkResolver(ctx context.Context, logf func(string, ...any)) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	start := time.Now()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", "www.cloudflare.com")
	if err != nil {
		logf("diag: system DNS: www.cloudflare.com failed after %v: %v", time.Since(start).Round(time.Millisecond), err)
		return
	}
	logf("diag: system DNS: www.cloudflare.com = %v in %v", addrs, time.Since(start).Round(time.Millisecond))
}

func logHandshake(logf func(string, ...any), s tunnel.Snapshot) {
	if s.LastHandshake.IsZero() {
		logf("diag: no handshake with the server yet (sent %d B, received %d B)", s.Tx, s.Rx)
		return
	}
	logf("diag: last handshake %v ago (sent %d B, received %d B)", time.Since(s.LastHandshake).Round(time.Second), s.Tx, s.Rx)
}

type plainDialer struct{}

func (plainDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// diag runs one report in the background; stop cancels it and waits, so
// nothing is logged after the tunnel is closed.
type diag struct {
	cancel context.CancelFunc
	done   chan struct{}
}

func startDiag(logf func(string, ...any), report func(ctx context.Context, logf func(string, ...any))) *diag {
	ctx, cancel := context.WithCancel(context.Background())
	d := &diag{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(d.done)
		select {
		case <-time.After(diagDelay):
		case <-ctx.Done():
			return
		}
		report(ctx, func(format string, args ...any) {
			if ctx.Err() == nil {
				logf(format, args...)
			}
		})
	}()
	return d
}

func (d *diag) stop() {
	if d == nil {
		return
	}
	d.cancel()
	<-d.done
}

// report writes the full tunnel's report.
func (t *FullTunnel) report(ctx context.Context, logf func(string, ...any)) {
	logHandshake(logf, t.Snapshot())
	logf("diag: encrypted traffic leaves through interface #%d", t.boundIdx.Load())
	logAddresses(logf, "tunnel "+ifaceName(t.luid), t.luid)
	logRoutes(logf)
	checkResolver(ctx, logf)
	checkDial(ctx, logf, "through the tunnel", plainDialer{})
}

// report writes the split tunnel's report.
func (t *SplitTunnel) report(ctx context.Context, logf func(string, ...any), vpnDialer split.Dialer) {
	if t.vpnNet != nil {
		logHandshake(logf, t.vpn.Snapshot())
	}
	logf("diag: physical interface #%d, capture adapter %s", t.physIndex.Load(), ifaceName(t.luid))
	logRoutes(logf)
	checkResolver(ctx, logf)
	checkDial(ctx, logf, "VPN path", vpnDialer)
	checkDial(ctx, logf, "direct path", t.direct)
}
