package service

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
	"github.com/rgoogoonani/wg-client-windows/internal/ipc"
	"github.com/rgoogoonani/wg-client-windows/internal/monitor"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
)

const testGames = `{"version":1,"updated":"2999-01-01","games":[
 {"id":"testgame","name":{"en":"Test Game","fa":"بازی آزمایشی"},"platforms":["windows","android"],
  "processes":{"windows":["test.exe"]},
  "regions":[{"id":"r1","name":{"en":"Tunnel"},"targets":[{"host":"game.test","icmp":true,"tcpPorts":[80]}]}]}]}`

// newGameHarness starts a service whose game list, Iran reference and
// internet reference all point at the in-process test server.
func newGameHarness(t *testing.T) *harness {
	t.Helper()
	return newGameHarnessWith(t, Options{})
}

func newGameHarnessWith(t *testing.T, opts Options) *harness {
	t.Helper()
	oldIran, oldNet := IranTargets, InternetTargets
	IranTargets = []gameping.Target{{Host: "127.0.0.1", ICMP: true, TCPPorts: []int{1}}}
	InternetTargets = []gameping.Target{{Host: "10.99.0.1", ICMP: true, TCPPorts: []int{80}}}
	oldInterval, oldURL := monitor.Interval, ProbeURL
	monitor.Interval = 100 * time.Millisecond
	ProbeURL = "http://10.99.0.1/"
	t.Cleanup(func() {
		IranTargets, InternetTargets, monitor.Interval, ProbeURL = oldIran, oldNet, oldInterval, oldURL
	})

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "cache"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cache", "game-servers.json"), []byte(testGames), 0o644); err != nil {
		t.Fatal(err)
	}
	opts.Gateway = func() (netip.Addr, error) { return netip.MustParseAddr("127.0.0.1"), nil }
	// The test servers are on loopback, which Windows' bypass prober (bound
	// to the physical address) cannot reach.
	opts.Bypass = func() gameping.Prober { return gameping.DirectProber{} }
	return newHarnessWith(t, dir, opts)
}

func TestGamesMonitorAndModes(t *testing.T) {
	h := newGameHarness(t)
	srv := startServer(t)
	var res ImportResult
	h.call(t, "profiles.import", ImportParams{Text: srv.ClientConfig}, &res)
	id := res.Imported[0].ID

	var info gameping.Info
	h.call(t, "games.list", nil, &info)
	if len(info.Games) != 1 || info.Games[0].ID != "testgame" || info.Source != "downloaded" {
		t.Fatalf("games.list = %+v", info)
	}

	// Rank profiles for the game, with a direct baseline.
	h.call(t, "games.test", map[string]any{"gameId": "testgame", "regionId": "r1", "direct": true}, nil)
	raw := h.waitEvent(t, "gametest", 40*time.Second, func(raw string) bool { return strings.Contains(raw, `"state":"done"`) })
	var ev struct {
		Data struct {
			Ranking GameRanking `json:"ranking"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &ev); err != nil {
		t.Fatal(err)
	}
	rk := ev.Data.Ranking
	if len(rk.Entries) != 2 || rk.Entries[0].ProfileID != id || !rk.Entries[0].Result.OK || rk.Entries[0].Result.Method != gameping.MethodICMP {
		t.Fatalf("ranking = %+v", rk)
	}
	if rk.Entries[1].ProfileID != DirectID || rk.Entries[1].Result.OK {
		t.Fatalf("direct baseline should not reach the tunnel-only server: %+v", rk.Entries[1])
	}
	var last *GameRanking
	h.call(t, "games.last", map[string]string{"gameId": "testgame", "regionId": "r1"}, &last)
	if last == nil || len(last.Entries) != 2 {
		t.Fatalf("games.last = %+v", last)
	}

	// Test all: quality through the tunnel and the line to the server.
	h.call(t, "probe.run", map[string]any{}, nil)
	raw = h.waitEvent(t, "probe", 40*time.Second, func(raw string) bool { return strings.Contains(raw, `"id":"`+id+`"`) })
	var pev struct {
		Data ProbeResult `json:"data"`
	}
	_ = json.Unmarshal([]byte(raw), &pev)
	pr := pev.Data
	if !pr.OK || pr.Quality == nil || !pr.Quality.OK || pr.Server == nil || !pr.Server.OK || pr.ServerLevel == nil || *pr.ServerLevel != monitor.LevelGreen {
		t.Fatalf("probe = %+v quality=%+v server=%+v", pr, pr.Quality, pr.Server)
	}

	// Smart connect picks the working profile.
	h.call(t, "tunnel.smartConnect", map[string]any{}, nil)
	h.waitEvent(t, "status", 30*time.Second, func(raw string) bool {
		return strings.Contains(raw, `"state":"connected"`) && strings.Contains(raw, id)
	})

	// The path monitor shows every hop green and names no culprit.
	var snap monitor.Snapshot
	h.call(t, "monitor.start", map[string]any{"gameId": "testgame", "regionId": "r1"}, &snap)
	deadline := time.Now().Add(30 * time.Second)
	for {
		raw = h.waitEvent(t, "monitor", 5*time.Second, func(string) bool { return true })
		h.call(t, "monitor.start", map[string]any{"gameId": "testgame", "regionId": "r1"}, &snap)
		// A sample lost on a busy machine keeps a hop red until it leaves
		// the window, so wait for the verdict too.
		ready := len(snap.Hops) == 5 && snap.Diagnosis == monitor.DiagOK
		for _, hop := range snap.Hops {
			ready = ready && hop.Status == monitor.StatusOK && hop.Samples >= 3
		}
		if ready || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	ids := []string{}
	for _, hop := range snap.Hops {
		ids = append(ids, string(hop.ID)+"/"+hop.Via+"/"+hop.Status)
	}
	want := "router/direct/ok iran/direct/ok server/direct/ok internet/tunnel/ok game/tunnel/ok"
	if strings.Join(ids, " ") != want || snap.Diagnosis != monitor.DiagOK {
		t.Fatalf("monitor hops = %v diagnosis = %s\n%+v", ids, snap.Diagnosis, snap)
	}
	h.call(t, "monitor.stop", nil, nil)

	// Gaming mode routes only the game and Discord through the VPN.
	var st store.Settings
	h.call(t, "mode.apply", map[string]any{"mode": "gaming", "gaming": map[string]any{"gameId": "testgame", "regionId": "r1", "includeDiscord": true, "pauseBackground": true, "quietNotifications": true}}, &st)
	if st.Mode != store.ModeGaming || st.Split.Mode != store.SplitInclude || st.KillSwitch {
		t.Fatalf("gaming settings = %+v", st)
	}
	names := []string{}
	for _, a := range st.Split.Apps {
		names = append(names, a.Value)
	}
	if !strings.Contains(strings.Join(names, ","), "test.exe") || !strings.Contains(strings.Join(names, ","), "Discord.exe") {
		t.Fatalf("gaming apps = %v", names)
	}
	if !h.core.backgroundPaused() {
		t.Fatal("background work should pause in gaming mode while connected")
	}
	h.call(t, "mode.apply", map[string]any{"mode": "everyday"}, &st)
	if st.Mode != store.ModeEveryday || st.Split.Mode != store.SplitOff || st.KillSwitch || !st.Split.BypassIranIPs || !st.Failover {
		t.Fatalf("everyday settings = %+v", st)
	}
	// Programs picked from the installed list are routed too, with or
	// without a game from the list.
	picked := []map[string]string{
		{"kind": "exe", "value": `C:\Games\My Game\game.exe`, "label": "My Game"},
		{"kind": "exe", "value": `c:\games\my game\GAME.exe`},
		{"kind": "bogus", "value": "x"},
	}
	h.call(t, "mode.apply", map[string]any{"mode": "gaming", "gaming": map[string]any{"gameId": "testgame", "apps": picked, "includeDiscord": false}}, &st)
	got := []string{}
	for _, a := range st.Split.Apps {
		got = append(got, a.Kind+"="+a.Value)
	}
	if strings.Join(got, " ") != `exe=C:\Games\My Game\game.exe name=test.exe` || len(st.Gaming.Apps) != 1 || st.Gaming.Apps[0].Label != "My Game" {
		t.Fatalf("gaming apps = %v, saved %+v", got, st.Gaming.Apps)
	}
	h.call(t, "mode.apply", map[string]any{"mode": "gaming", "gaming": map[string]any{"apps": picked[:1], "includeDiscord": true}}, &st)
	if st.Split.Mode != store.SplitInclude || len(st.Split.Apps) != 1+len(Presets["discord"]) {
		t.Fatalf("gaming with only a picked program = %+v", st.Split)
	}
	err := h.client.Call(context.Background(), "mode.apply", map[string]any{"mode": "gaming", "gaming": map[string]any{"gameId": ""}}, nil)
	var ie *ipc.Error
	if err == nil || !asIPC(err, &ie) || ie.Code != "bad_request" {
		t.Fatalf("gaming without a game: %v", err)
	}
	var rules []store.AppRule
	h.call(t, "presets.get", map[string]string{"preset": "games"}, &rules)
	found := false
	for _, r := range rules {
		found = found || r.Value == "test.exe"
	}
	if !found {
		t.Fatal("games preset should include programs from the game list")
	}
}

func TestFailoverPicksAnotherProfile(t *testing.T) {
	h := newGameHarness(t)
	srv := startServer(t)
	var res ImportResult
	h.call(t, "profiles.import", ImportParams{Text: srv.ClientConfig}, &res)
	good := res.Imported[0].ID
	// A profile whose server never answers.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	dead := strings.Replace(srv.ClientConfig, srv.Endpoint.String(), pc.LocalAddr().String(), 1)
	dead = strings.Replace(dead, "PersistentKeepalive = 5", "PersistentKeepalive = 6", 1)
	h.call(t, "profiles.import", ImportParams{Text: dead}, &res)
	if len(res.Imported) != 1 {
		t.Fatalf("import dead profile: %+v", res)
	}
	bad := res.Imported[0].ID

	h.core.failover(h.core.Manager.Session(), bad, "test")
	h.waitEvent(t, "notify", 40*time.Second, func(raw string) bool { return strings.Contains(raw, `"failover"`) && strings.Contains(raw, good) })
	h.waitEvent(t, "status", 30*time.Second, func(raw string) bool {
		return strings.Contains(raw, `"state":"connected"`) && strings.Contains(raw, good)
	})
	if _, active := h.core.Manager.ActiveConn(); active != good {
		t.Fatalf("active profile = %s, want %s", active, good)
	}
	// The failed profile is not probed again during the same failover.
	if _, ok := h.core.quality.get(bad); ok {
		t.Fatal("the failed profile should have been skipped")
	}
}
