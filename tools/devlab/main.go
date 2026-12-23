// Command devlab runs a self-contained test lab for UI work and screenshot
// tests: local AmneziaWG/WireGuard servers behind UDP relays that add
// realistic delay and jitter, a development service with those servers
// imported as configs, a "Lab" game region whose targets live inside the
// test servers, and optional seeded usage history. Start the browser UI
// against it with: wgclient --dev-ui <dir>.
//
// Everything it creates is test data; the configs are named "Lab …".
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
	"github.com/rgoogoonani/wg-client-windows/internal/ipc"
	"github.com/rgoogoonani/wg-client-windows/internal/service"
	"github.com/rgoogoonani/wg-client-windows/internal/stats"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
	"github.com/rgoogoonani/wg-client-windows/internal/testutil/awgserver"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel/awg"
)

type labServer struct {
	name          string
	ip            string // relay address the config points at
	awg           bool
	delay, jitter time.Duration // round trip
	usage         float64
	server        *awgserver.Server
	config        string
}

const (
	gatewayIP = "127.0.0.254"
	iranIP    = "127.0.0.250"
)

func main() {
	dir := flag.String("dir", "devdata", "data directory of the development service")
	seed := flag.Bool("seed-usage", true, "write 30 days of sample usage history")
	traffic := flag.Bool("traffic", true, "download through the active tunnel so speed and usage move")
	flag.Parse()
	log.SetFlags(0)

	servers := []*labServer{
		{name: "Lab DE-1", ip: "127.0.0.11", awg: true, delay: 7 * time.Millisecond, jitter: time.Millisecond, usage: 1},
		{name: "Lab NL-2", ip: "127.0.0.12", awg: true, delay: 14 * time.Millisecond, jitter: 2 * time.Millisecond, usage: 0.6},
		{name: "Lab FI-3", ip: "127.0.0.13", awg: false, delay: 24 * time.Millisecond, jitter: 4 * time.Millisecond, usage: 0.25},
		{name: "Lab TR-4", ip: "127.0.0.14", awg: true, delay: 38 * time.Millisecond, jitter: 9 * time.Millisecond, usage: 0.1},
	}
	delays := map[netip.Addr]labDelay{
		netip.MustParseAddr(gatewayIP): {time.Millisecond, 300 * time.Microsecond},
		netip.MustParseAddr(iranIP):    {5 * time.Millisecond, time.Millisecond},
		// Without the VPN the lab game server is "far away".
		netip.MustParseAddr("10.99.0.1"): {120 * time.Millisecond, 12 * time.Millisecond},
	}
	for _, s := range servers {
		obf := awgserver.Obfuscation{}
		if s.awg {
			obf = awgserver.DefaultObfuscation
		}
		// The server listens on 127.0.0.1; the config points at a relay on
		// 127.0.0.x that delays every datagram.
		srv, err := awgserver.Start("127.0.0.1", obf, "0.0.0.0/0")
		if err != nil {
			log.Fatalf("start %s: %v", s.name, err)
		}
		defer srv.Close()
		s.server = srv
		ra, err := startRelay(s.ip, srv.Endpoint, labDelay{s.delay, s.jitter})
		if err != nil {
			log.Fatalf("relay %s: %v", s.name, err)
		}
		s.config = strings.Replace(srv.ClientConfig, "Endpoint = "+srv.Endpoint.String(), "Endpoint = "+ra.String(), 1)
		delays[ra.Addr()] = labDelay{s.delay, s.jitter}
	}

	if err := os.MkdirAll(filepath.Join(*dir, "cache"), 0o700); err != nil {
		log.Fatal(err)
	}
	if err := writeLabGames(filepath.Join(*dir, "cache", "game-servers.json")); err != nil {
		log.Fatal(err)
	}

	// The path monitor's "Iran" and "internet" hops point into the lab.
	service.IranTargets = []gameping.Target{{Host: iranIP, ICMP: true, TCPPorts: []int{443}}}
	service.InternetTargets = []gameping.Target{{Host: "10.99.0.1", ICMP: true, TCPPorts: []int{80}}}
	service.ProbeURL = "http://10.99.0.1/"
	core, err := service.New(service.Options{
		DataDir:   *dir,
		Protector: store.NopProtector{},
		Driver:    &awg.NetDriver{},
		// Nothing is really blocked here, but the kill switch shows its state.
		Guard: func(on bool, _ store.Settings) error {
			log.Printf("kill switch holds the internet closed: %v", on)
			return nil
		},
		Gateway:   func() (netip.Addr, error) { return netip.MustParseAddr(gatewayIP), nil },
		Bypass:    func() gameping.Prober { return delayProber{gameping.DirectProber{}, delays} },
		IPInfo: func(ctx context.Context, c tunnel.Conn) (string, string, time.Duration, error) {
			return "203.0.113.7", "DE", 0, nil
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	core.Start()
	defer core.Stop()

	ctx := context.Background()
	call := func(method string, params any) (any, error) {
		b, _ := json.Marshal(params)
		return core.Call(ctx, method, b)
	}
	existing := map[string]string{}
	for _, p := range core.Store.List() {
		existing[p.Name] = p.ID
	}
	for _, s := range servers {
		if id, ok := existing[s.name]; ok {
			if _, err := call("profiles.updateConfig", map[string]any{"id": id, "text": s.config}); err != nil {
				log.Fatalf("update %s: %v", s.name, err)
			}
			continue
		}
		res, err := call("profiles.import", map[string]any{
			"files": []map[string]any{{"path": s.name + ".conf", "data": b64(s.config)}},
		})
		if err != nil {
			log.Fatalf("import %s: %v", s.name, err)
		}
		_ = res
	}
	if *seed {
		ids := map[string]string{}
		for _, p := range core.Store.List() {
			ids[p.Name] = p.ID
		}
		seedUsage(core.Stats, servers, ids)
	}

	addr := ipc.LocalAddress(*dir)
	ln, err := ipc.Listen(addr)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("lab ready; service listening on", addr)
	for _, s := range servers {
		fmt.Printf("  %-9s %s (rtt %v ± %v)\n", s.name, s.ip, s.delay, s.jitter)
	}
	sctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if *traffic {
		go browse(sctx, func() (dialer, bool) {
			c, _ := core.Manager.ActiveConn()
			if c == nil || core.Manager.Status().State != tunnel.StateConnected {
				return nil, false
			}
			return c.DialContext, true
		})
	}
	if err := ipc.Serve(sctx, ln, core, core.Bus); err != nil {
		log.Print(err)
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// writeLabGames writes the bundled game list plus a "Lab" region (inside the
// test servers) for every game, so game tests give real measurements.
func writeLabGames(path string) error {
	l := gameping.Bundled()
	lab := gameping.Region{
		ID:      "lab",
		Name:    gameping.Text{En: "Lab (test servers)", Fa: "آزمایشگاه (سرورهای تست)"},
		Targets: []gameping.Target{{Host: "10.99.0.1", ICMP: true, TCPPorts: []int{80}, UDPEcho: awgserver.EchoPort}},
	}
	for i := range l.Games {
		l.Games[i].Regions = append([]gameping.Region{lab}, l.Games[i].Regions...)
	}
	// Newer than any published list, so the daily download keeps it.
	l.Updated = "9999-12-31"
	b, err := json.MarshalIndent(l, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// seedUsage records 30 days of plausible traffic (more in the evening).
func seedUsage(rec *stats.Recorder, servers []*labServer, ids map[string]string) {
	now := time.Now()
	start := now.Add(-30 * 24 * time.Hour).Truncate(time.Hour)
	r := rand.New(rand.NewPCG(7, 11))
	for t := start; t.Before(now.Add(-2 * time.Minute)); t = t.Add(10 * time.Minute) {
		h := t.Hour()
		w := 0.15
		switch {
		case h >= 19 && h <= 23:
			w = 1
		case h >= 12 && h < 19:
			w = 0.5
		case h < 2:
			w = 0.4
		}
		recent := t.After(now.Add(-2 * time.Hour))
		for _, s := range servers {
			id := ids[s.name]
			if id == "" || r.Float64() > w*s.usage*1.2 {
				continue
			}
			rx := uint64((3 + r.Float64()*22) * 1e6 * w * s.usage)
			tx := rx / uint64(6+r.IntN(8))
			tt := t
			if recent {
				// Minute detail for the last hours.
				for m := 0; m < 10; m++ {
					mt := tt.Add(time.Duration(m) * time.Minute)
					rec.SetClock(func() time.Time { return mt }, time.Local)
					rec.Add(id, stats.Counter{Rx: rx / 10, Tx: tx / 10})
				}
				continue
			}
			rec.SetClock(func() time.Time { return tt }, time.Local)
			rec.Add(id, stats.Counter{Rx: rx, Tx: tx})
			if s.usage >= 0.6 && r.Float64() < 0.5 {
				for _, app := range []string{"Discord.exe", "VALORANT-Win64-Shipping.exe", "chrome.exe"} {
					rec.AddApp(id, app, stats.Counter{Rx: rx / uint64(2+r.IntN(4)), Tx: tx / 3})
				}
			}
		}
	}
	rec.SetClock(time.Now, time.Local)
	_ = rec.Flush()
}
