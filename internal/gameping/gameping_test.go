package gameping

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/testutil/awgserver"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel/awg"
)

func TestGradesAndScore(t *testing.T) {
	cases := []struct {
		ms, jit, loss float64
		want          Grade
	}{
		{40, 5, 0, GradeExcellent},
		{40, 12, 0, GradeGood},
		{40, 5, 4, GradeGood},
		{100, 5, 0, GradeGood},
		{100, 5, 10, GradeFair},
		{100, 5, 20, GradePoor},
		{150, 5, 0, GradeFair},
		{250, 5, 0, GradePoor},
		{250, 5, 20, GradePoor},
	}
	for _, c := range cases {
		if g := GradeFor(c.ms, c.jit, c.loss); g != c.want {
			t.Errorf("GradeFor(%v,%v,%v) = %s, want %s", c.ms, c.jit, c.loss, g, c.want)
		}
	}
	if s := Score(50, 5, 20); s != 50+10+200 {
		t.Fatalf("score = %v", s)
	}
	r := Result{Samples: []float64{10, 30, -1, 20, 20}}
	r.summarize()
	if !r.OK || r.Ms != 20 || r.Received != 4 || r.LossPct != 20 || r.JitterMs != 10 {
		t.Fatalf("summarize = %+v", r)
	}
	if median([]float64{1, 2, 3, 4}) != 2.5 {
		t.Fatal("median of even count")
	}
}

func TestBetterOrdering(t *testing.T) {
	ok := func(score, jit, loss float64) Result {
		return Result{OK: true, Score: score, JitterMs: jit, LossPct: loss}
	}
	list := []Result{{OK: false}, ok(80, 5, 0), ok(50, 9, 0), ok(50, 3, 0), ok(50, 3, 1)}
	Sort(list, func(r Result) Result { return r })
	want := []string{"50/3/0", "50/3/1", "50/9/0", "80/5/0", "fail"}
	for i, r := range list {
		got := "fail"
		if r.OK {
			got = fmt.Sprintf("%v/%v/%v", r.Score, r.JitterMs, r.LossPct)
		}
		if got != want[i] {
			t.Fatalf("position %d = %s, want %s", i, got, want[i])
		}
	}
}

// fakeProber answers according to per-method scripts.
type fakeProber struct {
	mu       sync.Mutex
	icmp     []time.Duration // 0 = lost
	udp      []time.Duration
	tcp      map[uint16][]time.Duration
	refused  map[uint16]bool
	resolved []netip.Addr
	calls    []string
}

func (f *fakeProber) next(list *[]time.Duration) (time.Duration, error) {
	if len(*list) == 0 {
		return 0, &timeoutError{"timeout"}
	}
	d := (*list)[0]
	*list = (*list)[1:]
	if d == 0 {
		return 0, &timeoutError{"timeout"}
	}
	return d, nil
}

func (f *fakeProber) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if f.resolved == nil {
		return nil, errors.New("nxdomain")
	}
	return f.resolved, nil
}

func (f *fakeProber) Ping(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "icmp")
	return f.next(&f.icmp)
}

func (f *fakeProber) UDPEcho(ctx context.Context, ap netip.AddrPort, timeout time.Duration) (time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "udp")
	return f.next(&f.udp)
}

func (f *fakeProber) Connect(ctx context.Context, ap netip.AddrPort, timeout time.Duration) (time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fmt.Sprintf("tcp:%d", ap.Port()))
	if f.refused[ap.Port()] {
		return 7 * time.Millisecond, syscall.ECONNREFUSED
	}
	l := f.tcp[ap.Port()]
	d, err := f.next(&l)
	f.tcp[ap.Port()] = l
	return d, err
}

var fastOpts = Options{ICMPInterval: time.Millisecond}

func TestMeasureTargetRules(t *testing.T) {
	ms := time.Millisecond
	ctx := context.Background()

	// ICMP with 3 of 5 replies is used.
	f := &fakeProber{icmp: []time.Duration{30 * ms, 0, 40 * ms, 0, 50 * ms}, tcp: map[uint16][]time.Duration{}}
	r := MeasureTarget(ctx, f, Target{Host: "1.2.3.4", ICMP: true, TCPPorts: []int{443}}, fastOpts)
	if r.Method != MethodICMP || r.Ms != 40 || r.LossPct != 40 || r.Grade != GradePoor {
		t.Fatalf("icmp: %+v", r)
	}

	// ICMP with 2 of 5 falls back to TCP.
	f = &fakeProber{icmp: []time.Duration{30 * ms, 0, 0, 0, 30 * ms}, tcp: map[uint16][]time.Duration{443: {60 * ms, 70 * ms, 65 * ms}}}
	r = MeasureTarget(ctx, f, Target{Host: "1.2.3.4", ICMP: true, TCPPorts: []int{443}}, fastOpts)
	if r.Method != MethodTCP || r.Ms != 65 || r.Port != 443 || r.LossPct != 0 {
		t.Fatalf("tcp fallback: %+v", r)
	}

	// UDP beacon is preferred and ICMP is not even tried.
	f = &fakeProber{udp: []time.Duration{20 * ms, 21 * ms, 22 * ms, 23 * ms, 24 * ms}, icmp: []time.Duration{1 * ms}, tcp: map[uint16][]time.Duration{}}
	r = MeasureTarget(ctx, f, Target{Host: "1.2.3.4", UDPEcho: 7770, ICMP: true}, fastOpts)
	if r.Method != MethodUDP || r.Ms != 22 || r.Port != 7770 {
		t.Fatalf("udp: %+v", r)
	}
	for _, c := range f.calls {
		if c == "icmp" {
			t.Fatal("ICMP was probed although the beacon answered")
		}
	}

	// A refused TCP connection is a valid round trip.
	f = &fakeProber{tcp: map[uint16][]time.Duration{}, refused: map[uint16]bool{9339: true}}
	r = MeasureTarget(ctx, f, Target{Host: "1.2.3.4", TCPPorts: []int{9339}}, fastOpts)
	if !r.OK || !r.TCPRefused || r.Ms != 7 {
		t.Fatalf("refused: %+v", r)
	}

	// Partial ICMP is reported when TCP fails completely.
	f = &fakeProber{icmp: []time.Duration{0, 0, 0, 90 * ms, 0}, tcp: map[uint16][]time.Duration{443: {0, 0, 0}}}
	r = MeasureTarget(ctx, f, Target{Host: "1.2.3.4", ICMP: true, TCPPorts: []int{443}}, fastOpts)
	if !r.OK || r.Method != MethodICMP || r.Ms != 90 || r.LossPct != 80 || r.Grade != GradePoor {
		t.Fatalf("partial: %+v", r)
	}

	// Nothing answers.
	f = &fakeProber{tcp: map[uint16][]time.Duration{}}
	r = MeasureTarget(ctx, f, Target{Host: "1.2.3.4", ICMP: true, TCPPorts: []int{443}}, fastOpts)
	if r.OK || r.Grade != GradeNone || r.Error == "" {
		t.Fatalf("unreachable: %+v", r)
	}

	// Resolution failure.
	r = MeasureTarget(ctx, f, Target{Host: "nope.example", ICMP: true}, fastOpts)
	if r.OK || !strings.Contains(r.Error, "cannot resolve") {
		t.Fatalf("resolve: %+v", r)
	}

	// Region keeps the best target.
	f = &fakeProber{tcp: map[uint16][]time.Duration{1: {80 * ms, 80 * ms, 80 * ms}, 2: {30 * ms, 30 * ms, 30 * ms}}}
	r = MeasureRegion(ctx, f, Region{ID: "x", Targets: []Target{{Host: "1.1.1.1", TCPPorts: []int{1}}, {Host: "2.2.2.2", TCPPorts: []int{2}}}}, fastOpts)
	if r.Ms != 30 || r.IP != "2.2.2.2" {
		t.Fatalf("region best: %+v", r)
	}
}

func TestBundledListAndParse(t *testing.T) {
	l := Bundled()
	win := l.ForPlatform("windows")
	if len(win) < 10 {
		t.Fatalf("only %d windows games", len(win))
	}
	g, ok := l.Game("pubg-mobile")
	if !ok || !contains(g.Platforms, "windows") || !contains(g.Platforms, "android") {
		t.Fatalf("PUBG Mobile must be on both platforms: %+v", g.Platforms)
	}
	if g.Processes == nil || len(g.Processes.Windows) == 0 {
		t.Fatal("PUBG Mobile needs emulator processes on Windows")
	}

	bad := `{"version":1,"updated":"2026-12-20","games":[
	 {"id":"a","name":{"en":"A"},"platforms":["windows"],"regions":[{"id":"r","targets":[{"host":"1.1.1.1","icmp":false}]}]},
	 {"id":"b","name":{"en":"B"},"platforms":["windows"],"regions":[{"id":"r","targets":[{"host":"x y","icmp":true},{"host":"b.example","tcpPorts":[0,443,70000]}]}]},
	 {"id":"b","name":{"en":"dup"},"platforms":["windows"],"regions":[{"id":"r","targets":[{"host":"1.1.1.1","icmp":true}]}]},
	 {"id":"c","name":{"en":"C"},"platforms":["android"],"dynamic":{"type":"valve-sdr","appid":730},"regions":[]}
	]}`
	pl, err := Parse([]byte(bad))
	if err != nil {
		t.Fatal(err)
	}
	if len(pl.Games) != 2 || pl.Games[0].ID != "b" || pl.Games[1].ID != "c" {
		t.Fatalf("games = %+v", pl.Games)
	}
	if ts := pl.Games[0].Regions[0].Targets; len(ts) != 1 || len(ts[0].TCPPorts) != 1 || ts[0].TCPPorts[0] != 443 {
		t.Fatalf("targets = %+v", ts)
	}
	for _, in := range []string{`{"version":2,"updated":"2026-12-20","games":[]}`, `{"version":1,"updated":"soon","games":[]}`, `{"version":1,"updated":"2026-12-20","games":[]}`, `nope`} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("Parse(%s) accepted", in)
		}
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

const sdrFixture = `{"revision":1,"pops":{
 "fra":{"desc":"Frankfurt (Germany)","relays":[{"ipv4":"155.133.226.1","port_range":[27015,27060]},{"ipv4":"155.133.226.2"},{"ipv4":"155.133.226.3"}]},
 "dxb":{"desc":"Dubai (UAE)","relays":[{"ipv4":"185.25.183.1"}]},
 "zzz":{"desc":"Nowhere","relays":[{"ipv4":"192.0.2.1"}]},
 "sham":{"desc":"Shanghai Mobile","service_address_ranges":["1.2.3.0/24"]}
},"success":true}`

func TestParseSDR(t *testing.T) {
	regions, err := ParseSDR([]byte(sdrFixture))
	if err != nil {
		t.Fatal(err)
	}
	if len(regions) != 3 || regions[0].ID != "dxb" || regions[1].ID != "fra" || regions[2].ID != "zzz" {
		t.Fatalf("regions = %+v", regions)
	}
	if regions[0].Name.Fa != "دبی" || len(regions[1].Targets) != 2 || !regions[1].Targets[0].ICMP {
		t.Fatalf("regions = %+v", regions)
	}
}

func TestCatalogRefreshAndDynamic(t *testing.T) {
	var mu sync.Mutex
	list := `{"version":1,"updated":"2099-01-01","games":[
	 {"id":"cs2","name":{"en":"Counter-Strike 2"},"platforms":["windows"],"dynamic":{"type":"valve-sdr","appid":730},"regions":[{"id":"lux","targets":[{"host":"146.66.152.1","icmp":true}]}]},
	 {"id":"mob","name":{"en":"Mobile only"},"platforms":["android"],"regions":[{"id":"r","targets":[{"host":"1.1.1.1","icmp":true}]}]}]}`
	sdrUp := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/list":
			fmt.Fprint(w, list)
		case strings.HasPrefix(r.URL.Path, "/sdr") && sdrUp:
			fmt.Fprint(w, sdrFixture)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	oldSDR := SDRURL
	SDRURL = srv.URL + "/sdr?appid=%d"
	defer func() { SDRURL = oldSDR }()

	dir := t.TempDir()
	c := NewCatalog(dir, "windows", srv.Client())
	c.URL = srv.URL + "/list"
	if c.Info().Source != "bundled" {
		t.Fatal("expected bundled list first")
	}
	changed, err := c.Refresh(context.Background())
	if err != nil || !changed {
		t.Fatalf("refresh: %v %v", changed, err)
	}
	info := c.Info()
	if info.Source != "downloaded" || len(info.Games) != 1 || info.Games[0].ID != "cs2" {
		t.Fatalf("info = %+v", info)
	}
	if _, err := os.Stat(filepath.Join(dir, "game-servers.json")); err != nil {
		t.Fatal("list was not cached")
	}
	// A new catalog starts from the cached list.
	c2 := NewCatalog(dir, "windows", srv.Client())
	if c2.Info().Updated != "2099-01-01" {
		t.Fatal("cached list not loaded")
	}
	// An older list is ignored.
	mu.Lock()
	list = strings.Replace(list, "2099-01-01", "2000-01-01", 1)
	mu.Unlock()
	if changed, err := c.Refresh(context.Background()); err != nil || changed || c.Info().Updated != "2099-01-01" {
		t.Fatalf("older list applied: %v %v", changed, err)
	}

	g, err := c.Game(context.Background(), "cs2")
	if err != nil || len(g.Regions) != 3 || g.Regions[0].ID != "dxb" {
		t.Fatalf("dynamic regions: %v %+v", err, g.Regions)
	}
	// Steam unreachable: the static fallback is used (after cache expiry).
	mu.Lock()
	sdrUp = false
	mu.Unlock()
	c.sdr = map[int]sdrCache{}
	g, err = c.Game(context.Background(), "cs2")
	if err != nil || len(g.Regions) != 1 || g.Regions[0].ID != "lux" {
		t.Fatalf("fallback regions: %v %+v", err, g.Regions)
	}
}

// TestThroughTunnel measures a real AmneziaWG tunnel: ICMP, TCP, a refused
// TCP port, a UDP beacon and DNS through the tunnel.
func TestThroughTunnel(t *testing.T) {
	srv, err := awgserver.Start("127.0.0.1", awgserver.DefaultObfuscation, "10.99.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	parsed, err := config.Parse(srv.ClientConfig, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tun, err := awg.NewNetTunnel(ctx, parsed.WG, awg.NetTunnelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	p := NetstackProber{Net: tun.Net()}

	r := MeasureTarget(ctx, p, Target{Host: "game.test", ICMP: true}, Options{})
	if !r.OK || r.Method != MethodICMP || r.Received != 5 || r.IP != "10.99.0.1" {
		t.Fatalf("icmp through tunnel: %+v", r)
	}
	r = MeasureTarget(ctx, p, Target{Host: "10.99.0.1", TCPPorts: []int{80}}, Options{})
	if !r.OK || r.Method != MethodTCP || r.TCPRefused || r.Received != 3 {
		t.Fatalf("tcp through tunnel: %+v", r)
	}
	r = MeasureTarget(ctx, p, Target{Host: "10.99.0.1", TCPPorts: []int{81}}, Options{})
	if !r.OK || !r.TCPRefused {
		t.Fatalf("refused through tunnel: %+v", r)
	}
	r = MeasureTarget(ctx, p, Target{Host: "10.99.0.1", UDPEcho: awgserver.EchoPort}, Options{})
	if !r.OK || r.Method != MethodUDP || r.Received != 5 {
		t.Fatalf("udp echo through tunnel: %+v", r)
	}
	r = MeasureTarget(ctx, p, Target{Host: "missing.test", ICMP: true}, Options{})
	if r.OK || !strings.Contains(r.Error, "cannot resolve") {
		t.Fatalf("missing name: %+v", r)
	}
}

func TestDirectProber(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p := DirectProber{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	r := MeasureTarget(ctx, p, Target{Host: "127.0.0.1", TCPPorts: []int{port}}, Options{})
	if !r.OK || r.Method != MethodTCP {
		t.Fatalf("tcp: %+v", r)
	}
	ln.Close()
	r = MeasureTarget(ctx, p, Target{Host: "127.0.0.1", TCPPorts: []int{port}}, Options{})
	if !r.OK || !r.TCPRefused {
		t.Fatalf("refused: %+v", r)
	}
	uc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, a, err := uc.ReadFrom(buf)
			if err != nil {
				return
			}
			uc.WriteTo(buf[:n], a)
		}
	}()
	r = MeasureTarget(ctx, p, Target{Host: "127.0.0.1", UDPEcho: uc.LocalAddr().(*net.UDPAddr).Port}, Options{})
	if !r.OK || r.Method != MethodUDP {
		t.Fatalf("udp: %+v", r)
	}
	// ICMP needs a raw or ping socket; skip when the system allows neither.
	if _, err := p.Ping(ctx, netip.MustParseAddr("127.0.0.1"), time.Second); errors.Is(err, ErrICMPUnavailable) {
		t.Skip("ICMP sockets are not permitted here")
	}
	r = MeasureTarget(ctx, p, Target{Host: "127.0.0.1", ICMP: true}, Options{})
	if !r.OK || r.Method != MethodICMP || r.Received != 5 {
		t.Fatalf("icmp: %+v", r)
	}
}
