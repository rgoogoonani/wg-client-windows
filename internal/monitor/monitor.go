// Package monitor continuously measures the quality of each step of the
// connection path: the local router, the internet inside Iran, the VPN
// server and the internet through the VPN (plus an optional game server),
// and explains in plain words where a problem is.
//
// Colors and thresholds are shared with the Android app. The ping scale is
// the user's: < 10 ms green, 10-20 lime, 20-30 yellow, 30-40 orange,
// > 40 red.
package monitor

import (
	"context"
	"math"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
)

// Level is a color step: 0 green, 1 lime, 2 yellow, 3 orange, 4 red.
type Level int

const (
	LevelGreen Level = iota
	LevelLime
	LevelYellow
	LevelOrange
	LevelRed
)

// Scale holds the upper bounds of levels 0-3. Values below Bounds[0] are
// green, below Bounds[1] lime, below Bounds[2] yellow, up to and including
// Bounds[3] orange, above red.
type Scale struct {
	Bounds [4]float64 `json:"bounds"`
}

// Level returns the color step of v.
func (s Scale) Level(v float64) Level {
	switch {
	case v < s.Bounds[0]:
		return LevelGreen
	case v < s.Bounds[1]:
		return LevelLime
	case v < s.Bounds[2]:
		return LevelYellow
	case v <= s.Bounds[3]:
		return LevelOrange
	}
	return LevelRed
}

// Shared scales.
var (
	// PingScale is the user's scale for the router, the internet in Iran
	// and the VPN server.
	PingScale = Scale{[4]float64{10, 20, 30, 40}}
	// RemotePingScale applies to destinations abroad reached through the
	// VPN (internet via VPN, game servers).
	RemotePingScale = Scale{[4]float64{60, 100, 150, 200}}
	JitterScale     = Scale{[4]float64{2, 5, 10, 20}}
	LossScale       = Scale{[4]float64{0.001, 1, 3, 5}}
)

// HopID names a step of the path.
type HopID string

const (
	HopRouter   HopID = "router"
	HopIran     HopID = "iran"
	HopServer   HopID = "server"
	HopInternet HopID = "internet"
	HopGame     HopID = "game"
)

// Candidate is one way to measure a hop, tried in order.
type Candidate struct {
	Prober gameping.Prober
	Target gameping.Target
	// Via is "direct" or "tunnel" (shown to the user).
	Via string
}

// HopSpec configures a hop.
type HopSpec struct {
	ID         HopID
	Label      string
	Candidates []Candidate
	Scale      Scale
}

// HopStatus values.
const (
	StatusMeasuring   = "measuring"
	StatusOK          = "ok"
	StatusUnreachable = "unreachable"
)

// HopStats is the live view of one hop.
type HopStats struct {
	ID            HopID           `json:"id"`
	Label         string          `json:"label,omitempty"`
	Status        string          `json:"status"`
	Host          string          `json:"host,omitempty"`
	IP            string          `json:"ip,omitempty"`
	Port          int             `json:"port,omitempty"`
	Method        gameping.Method `json:"method,omitempty"`
	Via           string          `json:"via,omitempty"`
	LastMs        float64         `json:"lastMs"`
	MedianMs      float64         `json:"medianMs"`
	AvgMs         float64         `json:"avgMs"`
	MinMs         float64         `json:"minMs"`
	MaxMs         float64         `json:"maxMs"`
	JitterMs      float64         `json:"jitterMs"`
	StdDevMs      float64         `json:"stdDevMs"`
	FluctuationMs float64         `json:"fluctuationMs"`
	Spikes        int             `json:"spikes"`
	LossPct       float64         `json:"lossPct"`
	Samples       int             `json:"samples"`
	PingLevel     Level           `json:"pingLevel"`
	JitterLevel   Level           `json:"jitterLevel"`
	LossLevel     Level           `json:"lossLevel"`
	Level         Level           `json:"level"`
	// History holds the last Window samples in ms (-1 = lost).
	History []float64 `json:"history"`
}

// Snapshot is published every interval.
type Snapshot struct {
	At        time.Time  `json:"at"`
	ProfileID string     `json:"profileId,omitempty"`
	Hops      []HopStats `json:"hops"`
	Level     Level      `json:"level"`
	// Diagnosis is a stable code the UI translates (see Diagnose).
	Diagnosis string `json:"diagnosis"`
	// Culprit is the hop the diagnosis points at.
	Culprit HopID `json:"culprit,omitempty"`
}

// Window is the number of samples kept per hop.
var Window = 60

// Interval between samples.
var Interval = time.Second

// probeTimeout bounds one sample.
var probeTimeout = 900 * time.Millisecond

// Monitor samples hops until stopped.
type Monitor struct {
	ProfileID string
	OnUpdate  func(Snapshot)

	hops   []*hop
	cancel context.CancelFunc
	done   chan struct{}
}

type method struct {
	cand Candidate
	kind gameping.Method
	ip   netip.Addr
	port int
}

type hop struct {
	spec HopSpec

	mu      sync.Mutex
	method  *method
	samples []float64
	fails   int
	status  string
}

// New creates a monitor for the given hops.
func New(profileID string, specs []HopSpec, onUpdate func(Snapshot)) *Monitor {
	m := &Monitor{ProfileID: profileID, OnUpdate: onUpdate}
	for _, s := range specs {
		m.hops = append(m.hops, &hop{spec: s, status: StatusMeasuring})
	}
	return m
}

// Start begins sampling.
func (m *Monitor) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	m.done = make(chan struct{})
	var wg sync.WaitGroup
	for _, h := range m.hops {
		wg.Add(1)
		go func(h *hop) {
			defer wg.Done()
			h.run(ctx)
		}(h)
	}
	go func() {
		t := time.NewTicker(Interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				wg.Wait()
				close(m.done)
				return
			case <-t.C:
				if m.OnUpdate != nil {
					m.OnUpdate(m.Snapshot())
				}
			}
		}
	}()
}

// Stop ends sampling and waits for the probes to finish.
func (m *Monitor) Stop() {
	if m.cancel == nil {
		return
	}
	m.cancel()
	<-m.done
}

// Snapshot computes the current view.
func (m *Monitor) Snapshot() Snapshot {
	s := Snapshot{At: time.Now(), ProfileID: m.ProfileID}
	for _, h := range m.hops {
		s.Hops = append(s.Hops, h.stats())
	}
	s.Level = LevelGreen
	for _, h := range s.Hops {
		if h.Status == StatusOK && h.Level > s.Level {
			s.Level = h.Level
		}
		if h.Status == StatusUnreachable {
			s.Level = LevelRed
		}
	}
	s.Diagnosis, s.Culprit = Diagnose(s.Hops)
	return s
}

func (h *hop) run(ctx context.Context) {
	t := time.NewTicker(Interval)
	defer t.Stop()
	for {
		h.sample(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (h *hop) sample(ctx context.Context) {
	h.mu.Lock()
	m := h.method
	h.mu.Unlock()
	if m == nil {
		m = h.discover(ctx)
		h.mu.Lock()
		h.method = m
		if m == nil {
			h.push(-1)
			h.fails++
			if h.fails >= 2 {
				h.status = StatusUnreachable
			}
			h.mu.Unlock()
			// Try again later without hammering.
			select {
			case <-ctx.Done():
			case <-time.After(4 * Interval):
			}
			return
		}
		h.mu.Unlock()
	}
	rtt, err := m.probe(ctx)
	if ctx.Err() != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil {
		h.push(-1)
		h.fails++
		// Rediscover after a run of losses (for example the server stopped
		// answering ICMP).
		if h.fails >= 5 {
			h.method = nil
		}
		return
	}
	h.fails = 0
	h.status = StatusOK
	h.push(math.Round(float64(rtt)/float64(time.Millisecond)*10) / 10)
}

func (h *hop) push(v float64) {
	h.samples = append(h.samples, v)
	if len(h.samples) > Window {
		h.samples = h.samples[len(h.samples)-Window:]
	}
}

func (m *method) probe(ctx context.Context) (time.Duration, error) {
	p := m.cand.Prober
	switch m.kind {
	case gameping.MethodUDP:
		return p.UDPEcho(ctx, netip.AddrPortFrom(m.ip, uint16(m.port)), probeTimeout)
	case gameping.MethodICMP:
		return p.Ping(ctx, m.ip, probeTimeout)
	default:
		rtt, err := p.Connect(ctx, netip.AddrPortFrom(m.ip, uint16(m.port)), probeTimeout)
		if err != nil && gameping.IsRefused(err) && rtt > 0 {
			return rtt, nil
		}
		return rtt, err
	}
}

// discover finds the first candidate and method that answers.
func (h *hop) discover(ctx context.Context) *method {
	for _, c := range h.spec.Candidates {
		if ctx.Err() != nil {
			return nil
		}
		ip, err := netip.ParseAddr(c.Target.Host)
		if err != nil {
			rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			addrs, rerr := c.Prober.Resolve(rctx, c.Target.Host)
			cancel()
			if rerr != nil || len(addrs) == 0 {
				continue
			}
			ip = addrs[0]
			for _, a := range addrs {
				if a.Unmap().Is4() {
					ip = a.Unmap()
					break
				}
			}
		}
		var tries []method
		if c.Target.UDPEcho > 0 {
			tries = append(tries, method{cand: c, kind: gameping.MethodUDP, ip: ip, port: c.Target.UDPEcho})
		}
		if c.Target.ICMP {
			tries = append(tries, method{cand: c, kind: gameping.MethodICMP, ip: ip})
		}
		for _, port := range c.Target.TCPPorts {
			tries = append(tries, method{cand: c, kind: gameping.MethodTCP, ip: ip, port: port})
		}
		for i := range tries {
			for attempt := 0; attempt < 2; attempt++ {
				if _, err := tries[i].probe(ctx); err == nil {
					m := tries[i]
					return &m
				}
				if ctx.Err() != nil {
					return nil
				}
			}
		}
	}
	return nil
}

func (h *hop) stats() HopStats {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := HopStats{ID: h.spec.ID, Label: h.spec.Label, Status: h.status, History: append([]float64{}, h.samples...)}
	if h.method != nil {
		st.Host = h.method.cand.Target.Host
		st.IP = h.method.ip.String()
		st.Method = h.method.kind
		st.Via = h.method.cand.Via
		if h.method.kind != gameping.MethodICMP {
			st.Port = h.method.port
		}
	}
	var ok []float64
	for _, v := range h.samples {
		if v >= 0 {
			ok = append(ok, v)
		}
	}
	st.Samples = len(h.samples)
	if st.Samples > 0 {
		st.LossPct = math.Round(float64(st.Samples-len(ok))/float64(st.Samples)*1000) / 10
	}
	if len(ok) == 0 {
		if st.Samples > 0 && h.status != StatusUnreachable {
			st.Status = StatusUnreachable
		}
		st.Level = LevelRed
		st.PingLevel, st.JitterLevel, st.LossLevel = LevelRed, LevelRed, LevelRed
		if h.status == StatusMeasuring {
			st.Status = StatusMeasuring
			st.Level = LevelGreen
			st.PingLevel, st.JitterLevel, st.LossLevel = 0, 0, 0
		}
		return st
	}
	for i := len(h.samples) - 1; i >= 0; i-- {
		if h.samples[i] >= 0 {
			st.LastMs = h.samples[i]
			break
		}
	}
	sorted := append([]float64(nil), ok...)
	sort.Float64s(sorted)
	n := len(sorted)
	if n%2 == 1 {
		st.MedianMs = sorted[n/2]
	} else {
		st.MedianMs = round1((sorted[n/2-1] + sorted[n/2]) / 2)
	}
	st.MinMs, st.MaxMs = sorted[0], sorted[n-1]
	st.FluctuationMs = round1(st.MaxMs - st.MinMs)
	var sum float64
	for _, v := range ok {
		sum += v
	}
	mean := sum / float64(n)
	st.AvgMs = round1(mean)
	var sq float64
	for _, v := range ok {
		sq += (v - mean) * (v - mean)
	}
	st.StdDevMs = round1(math.Sqrt(sq / float64(n)))
	if n > 1 {
		var j float64
		for i := 1; i < n; i++ {
			j += math.Abs(ok[i] - ok[i-1])
		}
		st.JitterMs = round1(j / float64(n-1))
	}
	for _, v := range ok {
		if v > 2*st.MedianMs && v-st.MedianMs >= 5 {
			st.Spikes++
		}
	}
	st.PingLevel = h.spec.Scale.Level(st.MedianMs)
	st.JitterLevel = JitterScale.Level(st.JitterMs)
	st.LossLevel = LossScale.Level(st.LossPct)
	st.Level = max(st.PingLevel, st.JitterLevel, st.LossLevel)
	st.Status = StatusOK
	return st
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }

// Diagnosis codes (translated by the UI).
const (
	DiagMeasuring      = "measuring"
	DiagOK             = "ok"
	DiagNoInternet     = "no_internet"
	DiagLocalNetwork   = "local_network"   // Wi-Fi / cable / router problem
	DiagISP            = "isp"             // the user's internet provider
	DiagServerRoute    = "server_route"    // the path to this VPN server
	DiagServerDown     = "server_down"     // the VPN server does not answer
	DiagVPNExit        = "vpn_exit"        // the VPN server's own internet
	DiagGameServer     = "game_server"     // the game server itself is far/slow
	DiagUnstableServer = "server_unstable" // ping OK but jitter/loss high
)

// Diagnose explains which hop limits the connection.
func Diagnose(hops []HopStats) (string, HopID) {
	byID := map[HopID]HopStats{}
	measuring := false
	for _, h := range hops {
		byID[h.ID] = h
		if h.Status == StatusMeasuring {
			measuring = true
		}
	}
	bad := func(id HopID) bool {
		h, ok := byID[id]
		return ok && h.Status == StatusOK && h.Level >= LevelOrange
	}
	down := func(id HopID) bool {
		h, ok := byID[id]
		return ok && h.Status == StatusUnreachable
	}
	has := func(id HopID) bool { _, ok := byID[id]; return ok }
	switch {
	case down(HopRouter) && (down(HopIran) || !has(HopIran)):
		return DiagNoInternet, HopRouter
	case bad(HopRouter):
		return DiagLocalNetwork, HopRouter
	case down(HopIran) && down(HopServer):
		return DiagNoInternet, HopIran
	case bad(HopIran):
		return DiagISP, HopIran
	case down(HopServer):
		return DiagServerDown, HopServer
	case bad(HopServer):
		h := byID[HopServer]
		if h.PingLevel < LevelOrange {
			return DiagUnstableServer, HopServer
		}
		return DiagServerRoute, HopServer
	case down(HopInternet) || bad(HopInternet):
		return DiagVPNExit, HopInternet
	case bad(HopGame) || down(HopGame):
		return DiagGameServer, HopGame
	case measuring:
		return DiagMeasuring, ""
	}
	return DiagOK, ""
}
