package service

import (
	"context"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
	"github.com/rgoogoonani/wg-client-windows/internal/monitor"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// Reference targets shared with the Android app.
var (
	IranTargets = []gameping.Target{
		{Host: "178.22.122.100", ICMP: true, TCPPorts: []int{443}},
		{Host: "www.aparat.com", TCPPorts: []int{443}},
	}
	InternetTargets = []gameping.Target{
		{Host: "1.1.1.1", ICMP: true, TCPPorts: []int{443}},
		{Host: "8.8.8.8", ICMP: true, TCPPorts: []int{443}},
	}
)

// monitorTTL stops a monitor nobody renews (the UI renews while visible).
var monitorTTL = 30 * time.Second

// MonitorParams select what to watch.
type MonitorParams struct {
	// ProfileID is the config whose server is measured; default: the
	// active one, else the last used.
	ProfileID string `json:"profileId"`
	GameID    string `json:"gameId"`
	RegionID  string `json:"regionId"`
}

type pathMonitor struct {
	// build is held while the monitor is replaced or stopped; mu only for
	// a look at the fields, so a report never waits for that.
	build sync.Mutex

	mu      sync.Mutex
	mon     *monitor.Monitor
	params  MonitorParams
	conn    tunnel.Conn
	network string // the physical network it was built for
	expires time.Time
	last    *monitor.Snapshot
	stopCh  chan struct{}
	pinned  bool // kept running by gaming mode
}

func (c *Core) resolveMonitorProfile(p MonitorParams) string {
	if p.ProfileID != "" {
		return p.ProfileID
	}
	if _, id := c.Manager.ActiveConn(); id != "" {
		return id
	}
	if id := c.Manager.ActiveProfileID(); id != "" {
		return id
	}
	return c.Settings.Get().LastProfileID
}

// serverTarget returns the VPN server address and the TCP ports to try.
func serverTarget(parsed *config.Parsed) (gameping.Target, bool) {
	ports := []int{}
	add := func(p int) {
		for _, x := range ports {
			if x == p {
				return
			}
		}
		if p > 0 && p < 65536 {
			ports = append(ports, p)
		}
	}
	var host string
	switch {
	case parsed.WG != nil:
		for _, peer := range parsed.WG.Peers {
			if !peer.Endpoint.IsEmpty() {
				host = peer.Endpoint.Host
				add(int(peer.Endpoint.Port))
				break
			}
		}
	case parsed.OVPN != nil && len(parsed.OVPN.Remotes) > 0:
		r := parsed.OVPN.Remotes[0]
		host = r.Host
		add(int(r.Port))
	}
	if host == "" {
		return gameping.Target{}, false
	}
	for _, p := range []int{443, 22, 80} {
		add(p)
	}
	return gameping.Target{Host: host, ICMP: true, TCPPorts: ports}, true
}

// tunnelGateway guesses the server's address inside the tunnel.
func tunnelGateway(parsed *config.Parsed) (netip.Addr, bool) {
	if parsed.WG == nil {
		return netip.Addr{}, false
	}
	for _, p := range parsed.WG.Interface.Addresses {
		if !p.Addr().Is4() {
			continue
		}
		pfx := p
		if p.Bits() >= 31 {
			pfx = netip.PrefixFrom(p.Addr(), 24)
		}
		gw := pfx.Masked().Addr().Next()
		if gw != p.Addr() {
			return gw, true
		}
	}
	return netip.Addr{}, false
}

func (c *Core) buildHops(p MonitorParams, conn tunnel.Conn, connected bool) []monitor.HopSpec {
	direct := bypass(c)
	var hops []monitor.HopSpec
	gwFn := c.opts.Gateway
	if gwFn == nil {
		gwFn = defaultGateway
	}
	if gw, err := gwFn(); err == nil {
		hops = append(hops, monitor.HopSpec{ID: monitor.HopRouter, Scale: monitor.PingScale, Candidates: []monitor.Candidate{
			{Prober: direct, Target: gameping.Target{Host: gw.String(), ICMP: true, TCPPorts: []int{80, 443, 53}}, Via: "direct"},
		}})
	}
	var iran []monitor.Candidate
	for _, t := range IranTargets {
		iran = append(iran, monitor.Candidate{Prober: direct, Target: t, Via: "direct"})
	}
	hops = append(hops, monitor.HopSpec{ID: monitor.HopIran, Scale: monitor.PingScale, Candidates: iran})

	var tun gameping.Prober
	if connected && conn != nil {
		tun = gameping.ProberFor(conn)
	}
	if parsed, err := c.parsedProfile(p.ProfileID); err == nil {
		if t, ok := serverTarget(parsed); ok {
			cands := []monitor.Candidate{{Prober: direct, Target: t, Via: "direct"}}
			if tun != nil {
				if gw, ok := tunnelGateway(parsed); ok {
					cands = append(cands, monitor.Candidate{Prober: tun, Target: gameping.Target{Host: gw.String(), ICMP: true}, Via: "tunnel"})
				}
			}
			label := t.Host
			if len(t.TCPPorts) > 0 {
				label = t.Host + ":" + strconv.Itoa(t.TCPPorts[0])
			}
			hops = append(hops, monitor.HopSpec{ID: monitor.HopServer, Label: label, Scale: monitor.PingScale, Candidates: cands})
		}
	}
	if tun != nil {
		var inet []monitor.Candidate
		for _, t := range InternetTargets {
			inet = append(inet, monitor.Candidate{Prober: tun, Target: t, Via: "tunnel"})
		}
		hops = append(hops, monitor.HopSpec{ID: monitor.HopInternet, Scale: monitor.RemotePingScale, Candidates: inet})
		if p.GameID != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			g, err := c.games.catalog.Game(ctx, p.GameID)
			cancel()
			if err == nil {
				if r, err := findRegion(g, p.RegionID); err == nil {
					var gc []monitor.Candidate
					for _, t := range r.Targets {
						gc = append(gc, monitor.Candidate{Prober: tun, Target: t, Via: "tunnel"})
					}
					hops = append(hops, monitor.HopSpec{ID: monitor.HopGame, Label: g.Name.En + " · " + r.Name.En, Scale: monitor.RemotePingScale, Candidates: gc})
				}
			}
		}
	}
	return hops
}

// startMonitor starts or renews the path monitor.
func (c *Core) startMonitor(p MonitorParams, pinned bool) monitor.Snapshot {
	p.ProfileID = c.resolveMonitorProfile(p)
	conn, active := c.Manager.ActiveConn()
	connected := conn != nil && active == p.ProfileID && c.Manager.Status().State == tunnel.StateConnected
	if !connected {
		conn = nil
	}
	network := c.networkID()
	pm := &c.pathmon
	pm.build.Lock()
	defer pm.build.Unlock()
	pm.mu.Lock()
	pm.expires = time.Now().Add(monitorTTL)
	pm.pinned = pm.pinned || pinned
	old, last := pm.mon, pm.last
	same := old != nil && pm.params == p && pm.conn == conn && pm.network == network
	if !same {
		pm.mon = nil
	}
	pm.mu.Unlock()
	if same {
		if last != nil {
			return *last
		}
		return old.Snapshot()
	}
	if old != nil {
		old.Stop()
	}
	var mon *monitor.Monitor
	mon = monitor.New(p.ProfileID, c.buildHops(p, conn, connected), func(s monitor.Snapshot) {
		pm.mu.Lock()
		current := pm.mon == mon
		if current {
			pm.last = &s
		}
		pm.mu.Unlock()
		if current {
			c.Bus.Publish("monitor", s)
		}
	})
	pm.mu.Lock()
	pm.mon, pm.params, pm.conn, pm.network, pm.last = mon, p, conn, network, nil
	if pm.stopCh == nil {
		pm.stopCh = make(chan struct{})
		go c.monitorWatchdog(pm.stopCh)
	}
	pm.mu.Unlock()
	mon.Start()
	return mon.Snapshot()
}

// networkID tells physical networks apart: measurements outside the VPN are
// bound to the network they started on.
func (c *Core) networkID() string {
	if c.opts.Gateway != nil {
		gw, _ := c.opts.Gateway()
		return gw.String()
	}
	return physicalNetwork()
}

func (c *Core) stopMonitor(unpin bool) {
	pm := &c.pathmon
	pm.build.Lock()
	defer pm.build.Unlock()
	pm.mu.Lock()
	if unpin {
		pm.pinned = false
	}
	mon := pm.mon
	pm.mon = nil
	if pm.stopCh != nil {
		close(pm.stopCh)
		pm.stopCh = nil
	}
	pm.mu.Unlock()
	if mon != nil {
		mon.Stop()
	}
}

// monitorWatchdog stops an expired monitor and rebuilds it when the
// connection changes.
func (c *Core) monitorWatchdog(stop <-chan struct{}) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		pm := &c.pathmon
		pm.mu.Lock()
		expired := !pm.pinned && time.Now().After(pm.expires)
		params, cur, network := pm.params, pm.conn, pm.network
		running := pm.mon != nil
		pm.mu.Unlock()
		if !running {
			continue
		}
		if expired {
			go c.stopMonitor(false)
			continue
		}
		conn, active := c.Manager.ActiveConn()
		connected := conn != nil && c.Manager.Status().State == tunnel.StateConnected
		if !connected {
			conn = nil
		}
		want := c.resolveMonitorProfile(MonitorParams{ProfileID: ""})
		if c.networkID() != network || (connected && active == params.ProfileID && conn != cur) || (!connected && cur != nil) || (connected && params.ProfileID != active && want == active && cur == nil) {
			if connected && params.ProfileID != active {
				params.ProfileID = active
			}
			c.startMonitor(params, false)
		}
	}
}

func (c *Core) registerMonitorMethods() {
	c.methods["monitor.start"] = typed(func(ctx context.Context, p MonitorParams) (monitor.Snapshot, error) {
		return c.startMonitor(p, false), nil
	})
	c.methods["monitor.stop"] = typed(func(ctx context.Context, _ empty) (empty, error) {
		c.stopMonitor(true)
		return empty{}, nil
	})
	c.methods["monitor.scales"] = typed(func(ctx context.Context, _ empty) (map[string]monitor.Scale, error) {
		return map[string]monitor.Scale{
			"ping": monitor.PingScale, "remotePing": monitor.RemotePingScale,
			"jitter": monitor.JitterScale, "loss": monitor.LossScale,
		}, nil
	})
}
