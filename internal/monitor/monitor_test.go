package monitor

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
	"github.com/rgoogoonani/wg-client-windows/internal/testutil/awgserver"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel/awg"
)

func TestScaleBoundaries(t *testing.T) {
	cases := map[float64]Level{0: LevelGreen, 9.9: LevelGreen, 10: LevelLime, 19.9: LevelLime, 20: LevelYellow, 29.9: LevelYellow, 30: LevelOrange, 40: LevelOrange, 40.1: LevelRed, 300: LevelRed}
	for v, want := range cases {
		if got := PingScale.Level(v); got != want {
			t.Errorf("PingScale.Level(%v) = %d, want %d", v, got, want)
		}
	}
	if LossScale.Level(0) != LevelGreen || LossScale.Level(0.5) != LevelLime || LossScale.Level(5) != LevelOrange || LossScale.Level(6) != LevelRed {
		t.Fatal("loss scale")
	}
	if JitterScale.Level(1.9) != LevelGreen || JitterScale.Level(20) != LevelOrange || JitterScale.Level(21) != LevelRed {
		t.Fatal("jitter scale")
	}
}

func TestDiagnose(t *testing.T) {
	ok := func(id HopID) HopStats { return HopStats{ID: id, Status: StatusOK, Level: LevelGreen} }
	badPing := func(id HopID) HopStats {
		return HopStats{ID: id, Status: StatusOK, Level: LevelRed, PingLevel: LevelRed}
	}
	jittery := func(id HopID) HopStats {
		return HopStats{ID: id, Status: StatusOK, Level: LevelRed, PingLevel: LevelLime, JitterLevel: LevelRed}
	}
	down := func(id HopID) HopStats { return HopStats{ID: id, Status: StatusUnreachable} }
	cases := []struct {
		hops []HopStats
		want string
	}{
		{[]HopStats{ok(HopRouter), ok(HopIran), ok(HopServer), ok(HopInternet)}, DiagOK},
		{[]HopStats{down(HopRouter), down(HopIran), down(HopServer)}, DiagNoInternet},
		{[]HopStats{jittery(HopRouter), badPing(HopIran), badPing(HopServer)}, DiagLocalNetwork},
		{[]HopStats{ok(HopRouter), badPing(HopIran), badPing(HopServer)}, DiagISP},
		{[]HopStats{ok(HopRouter), ok(HopIran), badPing(HopServer)}, DiagServerRoute},
		{[]HopStats{ok(HopRouter), ok(HopIran), jittery(HopServer)}, DiagUnstableServer},
		{[]HopStats{ok(HopRouter), ok(HopIran), down(HopServer)}, DiagServerDown},
		{[]HopStats{ok(HopRouter), ok(HopIran), ok(HopServer), badPing(HopInternet)}, DiagVPNExit},
		{[]HopStats{ok(HopRouter), ok(HopIran), ok(HopServer), ok(HopInternet), down(HopGame)}, DiagGameServer},
		{[]HopStats{ok(HopRouter), {ID: HopIran, Status: StatusMeasuring}}, DiagMeasuring},
	}
	for i, c := range cases {
		if got, _ := Diagnose(c.hops); got != c.want {
			t.Errorf("case %d: %s, want %s", i, got, c.want)
		}
	}
}

// scripted is a prober whose ICMP answers with fixed delays and whose TCP
// fails, to exercise discovery and statistics.
type scripted struct {
	mu    sync.Mutex
	delay []time.Duration
	i     int
	dead  bool
}

func (s *scripted) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
}

func (s *scripted) Ping(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead {
		return 0, errors.New("timeout")
	}
	d := s.delay[s.i%len(s.delay)]
	s.i++
	if d == 0 {
		return 0, errors.New("lost")
	}
	return d, nil
}

func (s *scripted) Connect(ctx context.Context, ap netip.AddrPort, timeout time.Duration) (time.Duration, error) {
	return 0, errors.New("filtered")
}

func (s *scripted) UDPEcho(ctx context.Context, ap netip.AddrPort, timeout time.Duration) (time.Duration, error) {
	return 0, errors.New("no beacon")
}

func withFastInterval(t *testing.T) {
	old, oldW := Interval, Window
	Interval = 20 * time.Millisecond
	t.Cleanup(func() { Interval, Window = old, oldW })
}

func waitFor(t *testing.T, m *Monitor, ok func(Snapshot) bool) Snapshot {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		s := m.Snapshot()
		if ok(s) {
			return s
		}
		time.Sleep(20 * time.Millisecond)
	}
	s := m.Snapshot()
	t.Fatalf("condition not reached: %+v", s)
	return s
}

func TestMonitorStatsAndDiagnosis(t *testing.T) {
	withFastInterval(t)
	ms := time.Millisecond
	router := &scripted{delay: []time.Duration{2 * ms, 3 * ms}}
	iran := &scripted{delay: []time.Duration{15 * ms, 15 * ms, 15 * ms, 0}}
	server := &scripted{delay: []time.Duration{35 * ms, 70 * ms}}
	var updates int
	var mu sync.Mutex
	m := New("p1", []HopSpec{
		{ID: HopRouter, Scale: PingScale, Candidates: []Candidate{{Prober: router, Target: gameping.Target{Host: "192.168.1.1", ICMP: true}, Via: "direct"}}},
		{ID: HopIran, Scale: PingScale, Candidates: []Candidate{{Prober: iran, Target: gameping.Target{Host: "178.22.122.100", ICMP: true, TCPPorts: []int{443}}, Via: "direct"}}},
		{ID: HopServer, Scale: PingScale, Candidates: []Candidate{
			{Prober: &scripted{dead: true}, Target: gameping.Target{Host: "vpn.example", ICMP: true, TCPPorts: []int{51820}}, Via: "direct"},
			{Prober: server, Target: gameping.Target{Host: "10.8.1.1", ICMP: true}, Via: "tunnel"},
		}},
	}, func(Snapshot) { mu.Lock(); updates++; mu.Unlock() })
	m.Start()
	defer m.Stop()
	s := waitFor(t, m, func(s Snapshot) bool {
		for _, h := range s.Hops {
			if h.Samples < 12 {
				return false
			}
		}
		return true
	})
	r, i, sv := s.Hops[0], s.Hops[1], s.Hops[2]
	if r.Level != LevelGreen || r.PingLevel != LevelGreen || r.JitterMs != 1 || r.LossPct != 0 {
		t.Fatalf("router = %+v", r)
	}
	if i.PingLevel != LevelLime || i.LossPct < 20 || i.Level != LevelRed || i.Method != gameping.MethodICMP {
		t.Fatalf("iran = %+v", i)
	}
	if sv.Via != "tunnel" || sv.IP != "10.8.1.1" || sv.FluctuationMs != 35 || sv.MinMs != 35 || sv.MaxMs != 70 || sv.JitterMs != 35 {
		t.Fatalf("server = %+v", sv)
	}
	if s.Diagnosis != DiagISP || s.Culprit != HopIran {
		t.Fatalf("diagnosis = %s (%s)", s.Diagnosis, s.Culprit)
	}
	mu.Lock()
	n := updates
	mu.Unlock()
	if n == 0 {
		t.Fatal("no updates published")
	}
}

func TestMonitorUnreachable(t *testing.T) {
	withFastInterval(t)
	m := New("", []HopSpec{
		{ID: HopRouter, Scale: PingScale, Candidates: []Candidate{{Prober: &scripted{delay: []time.Duration{time.Millisecond}}, Target: gameping.Target{Host: "192.168.1.1", ICMP: true}}}},
		{ID: HopIran, Scale: PingScale, Candidates: []Candidate{{Prober: &scripted{delay: []time.Duration{5 * time.Millisecond}}, Target: gameping.Target{Host: "178.22.122.100", ICMP: true}}}},
		{ID: HopServer, Scale: PingScale, Candidates: []Candidate{{Prober: &scripted{dead: true}, Target: gameping.Target{Host: "vpn.example", ICMP: true}}}},
	}, nil)
	m.Start()
	defer m.Stop()
	s := waitFor(t, m, func(s Snapshot) bool { return s.Diagnosis == DiagServerDown })
	if s.Level != LevelRed || s.Hops[2].Status != StatusUnreachable {
		t.Fatalf("snapshot = %+v", s)
	}
}

// TestMonitorRealTunnel measures the server hop through a real tunnel.
func TestMonitorRealTunnel(t *testing.T) {
	withFastInterval(t)
	srv, err := awgserver.Start("127.0.0.1", awgserver.DefaultObfuscation, "10.99.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	parsed, err := config.Parse(srv.ClientConfig, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tun, err := awg.NewNetTunnel(ctx, parsed.WG, awg.NetTunnelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	m := New("", []HopSpec{{ID: HopInternet, Scale: RemotePingScale, Candidates: []Candidate{
		{Prober: gameping.NetstackProber{Net: tun.Net()}, Target: gameping.Target{Host: "game.test", ICMP: true}, Via: "tunnel"},
	}}}, nil)
	m.Start()
	defer m.Stop()
	s := waitFor(t, m, func(s Snapshot) bool { return s.Hops[0].Samples >= 10 })
	h := s.Hops[0]
	// Real round trips on a shared CI machine can spike (47 ms seen once),
	// which colors jitter and then the diagnosis; the median ping stays green.
	calm := h.JitterLevel == LevelGreen
	if h.Status != StatusOK || h.LossPct != 0 || h.PingLevel != LevelGreen || h.IP != "10.99.0.1" || calm && s.Diagnosis != DiagOK {
		t.Fatalf("hop = %+v diag=%s", h, s.Diagnosis)
	}
}
