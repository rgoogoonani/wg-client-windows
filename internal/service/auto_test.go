package service

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/monitor"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

func TestJobReplacesTheRunningOne(t *testing.T) {
	var j job
	var log []string
	stopped := func(kind string) { log = append(log, "stopped "+kind) }
	a := j.begin("a", time.Minute, stopped)
	b := j.begin("b", time.Minute, stopped)
	if a.ctx.Err() == nil || b.ctx.Err() != nil {
		t.Fatal("the first run must end, the second go on")
	}
	if a.report(func() { log = append(log, "late") }) {
		t.Fatal("a replaced run could still report")
	}
	a.finish(func() { log = append(log, "late end") })
	b.finish(func() { log = append(log, "b done") })
	j.stop()
	if got := strings.Join(log, ", "); got != "stopped a, b done" {
		t.Fatal(got)
	}
	if j.busy() {
		t.Fatal("still busy")
	}
}

// deadProfile imports a WireGuard profile whose server never answers.
func deadProfile(t *testing.T, h *harness, n int) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	text := strings.Replace(plainWG, "192.0.2.1:51820", pc.LocalAddr().String(), 1)
	text = strings.Replace(text, "10.0.0.2/32", fmt.Sprintf("10.0.0.%d/32", n), 1)
	var res ImportResult
	h.call(t, "profiles.import", ImportParams{Text: text}, &res)
	if len(res.Imported) != 1 {
		t.Fatalf("import: %+v", res)
	}
	return res.Imported[0].ID
}

func has(parts ...string) func(string) bool {
	return func(raw string) bool {
		for _, p := range parts {
			if !strings.Contains(raw, p) {
				return false
			}
		}
		return true
	}
}

// Smart connect takes a while; what the user does meanwhile wins.
func TestSmartConnectGivesWayToTheUser(t *testing.T) {
	h := newGameHarness(t)
	deadProfile(t, h, 2)
	h.call(t, "tunnel.smartConnect", map[string]any{}, nil)
	h.waitEvent(t, "smart", 5*time.Second, has(`"state":"testing"`))
	h.call(t, "tunnel.disconnect", nil, nil)
	h.waitEvent(t, "smart", 5*time.Second, has(`"state":"cancelled"`))
	if h.core.auto.busy() {
		t.Fatal("still choosing a profile")
	}
	if s := h.core.Manager.Status(); s.State != tunnel.StateDisconnected {
		t.Fatalf("state = %s", s.State)
	}
}

func TestSmartConnectWithoutWorkingProfile(t *testing.T) {
	h := newGameHarness(t)
	h.call(t, "tunnel.smartConnect", map[string]any{}, nil)
	h.waitEvent(t, "smart", 5*time.Second, has(`"state":"failed"`, `"errorCode":"no_working_profile"`))
}

// Failover must not connect again after the user disconnected.
func TestFailoverGivesWayToTheUser(t *testing.T) {
	h := newGameHarness(t)
	srv := startServer(t)
	var res ImportResult
	h.call(t, "profiles.import", ImportParams{Text: srv.ClientConfig}, &res)
	bad := deadProfile(t, h, 2)
	h.call(t, "tunnel.connect", idParam{bad}, nil)
	session := h.core.Manager.Session()
	h.call(t, "tunnel.disconnect", nil, nil)
	h.core.failover(session, bad, "test")
	if s := h.core.Manager.Status(); s.State != tunnel.StateDisconnected {
		t.Fatalf("failover connected against the user's will: %+v", s)
	}
}

func TestFailoverDue(t *testing.T) {
	start := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	conn := tunnel.Status{State: tunnel.StateConnecting, ProfileID: "a"}
	lost := tunnel.Status{State: tunnel.StateReconnecting, ProfileID: "a"}
	offline := tunnel.Status{State: tunnel.StateReconnecting, ProfileID: "a", Warning: tunnel.CodeNoNetwork}
	up := tunnel.Status{State: tunnel.StateConnected, ProfileID: "a"}

	var f failoverState
	if f.due(conn, at(0)) != "" || f.due(conn, at(40)) != "" {
		t.Fatal("too early")
	}
	if f.due(conn, at(50)) != "a" {
		t.Fatal("a profile that never connects must be replaced, too")
	}
	f = failoverState{}
	f.due(lost, at(0))
	f.due(offline, at(30)) // not the profile's fault
	if f.due(lost, at(50)) != "" || f.due(lost, at(90)) != "" {
		t.Fatal("time without a network must not count")
	}
	if f.due(lost, at(96)) != "a" {
		t.Fatal("lost for long enough")
	}
	// A search that found nothing is not repeated at once.
	f = failoverState{fruitless: 1, notBefore: at(120)}
	f.due(lost, at(0))
	if f.due(lost, at(100)) != "" || f.due(lost, at(121)) != "a" {
		t.Fatal("the pause is not kept")
	}
	f.due(up, at(130))
	if f.fruitless != 0 || !f.notBefore.IsZero() {
		t.Fatal("a good connection starts over")
	}
}

// Results of failed tests may be the network's fault and must not keep a
// profile out for long.
func TestTrusted(t *testing.T) {
	ago := func(d time.Duration, ok bool) ProbeResult { return ProbeResult{OK: ok, At: time.Now().Add(-d)} }
	if !trusted(ago(5*time.Minute, true)) || trusted(ago(11*time.Minute, true)) || trusted(ago(time.Minute, false)) || !trusted(ago(time.Second, false)) {
		t.Fatal("wrong ages")
	}
}

// Starting the monitor again and again while it reports used to deadlock.
func TestMonitorCanBeRestartedAnyTime(t *testing.T) {
	h := newGameHarness(t)
	monitor.Interval = time.Millisecond
	ids := []string{deadProfile(t, h, 2), deadProfile(t, h, 3)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		for w := range 3 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range 25 {
					h.core.startMonitor(MonitorParams{ProfileID: ids[(i+w)%2]}, false)
					if i%10 == 9 {
						h.core.stopMonitor(true)
					}
				}
			}()
		}
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("the monitor hangs")
	}
	h.core.stopMonitor(true)
}

func appNames(rules []store.AppRule) string {
	var names []string
	for _, r := range rules {
		names = append(names, r.Value)
	}
	return strings.Join(names, " ")
}

const discordApps = "Discord.exe DiscordPTB.exe DiscordCanary.exe"

// modeHarness changes modes and split tunnel rules the way the UI does.
type modeHarness struct {
	*harness
	t *testing.T
}

func (h modeHarness) apply(mode string) store.Settings {
	h.t.Helper()
	g := h.core.Settings.Get().Gaming
	g.GameID = "testgame"
	h.call(h.t, "mode.apply", map[string]any{"mode": mode, "gaming": g}, nil)
	return h.core.Settings.Get()
}

func (h modeHarness) split(mode string, apps ...string) store.Settings {
	h.t.Helper()
	s := h.core.Settings.Get().Split
	s.Mode, s.Apps = mode, nil
	for _, a := range apps {
		s.Apps = append(s.Apps, store.AppRule{Kind: "name", Value: a})
	}
	h.call(h.t, "settings.set", map[string]any{"split": s}, nil)
	return h.core.Settings.Get()
}

// There is one list of selected programs: gaming mode uses it, and nothing
// but the split tunnel page changes it.
func TestGamingModeSharesTheProgramList(t *testing.T) {
	h := modeHarness{newGameHarness(t), t}
	h.split("include", "Telegram.exe")
	h.call(t, "settings.set", map[string]any{"killSwitch": true}, nil)

	st := h.apply("gaming") // the first time adds the games and Discord
	if got := appNames(st.Split.Apps); got != "Telegram.exe test.exe "+discordApps || st.Split.Mode != store.SplitInclude || st.KillSwitch {
		t.Fatalf("gaming: %s, %+v", got, st)
	}
	own := h.split("include", "Telegram.exe", "mygame.exe").Split
	own.BypassIranIPs = !own.BypassIranIPs
	h.call(t, "settings.set", map[string]any{"split": own}, nil)
	st = h.apply("gaming") // another game for the ping test
	if got := appNames(st.Split.Apps); got != "Telegram.exe mygame.exe" || st.Split.BypassIranIPs != own.BypassIranIPs {
		t.Fatalf("after another test game: %s, %+v", got, st.Split)
	}
	st = h.apply("everyday")
	if got := appNames(st.Split.Apps); got != "Telegram.exe mygame.exe" || st.Split.Mode != store.SplitOff || !st.KillSwitch || st.BeforeGaming != nil {
		t.Fatalf("after gaming: %s, %+v", got, st)
	}
	if got := appNames(h.apply("gaming").Split.Apps); got != "Telegram.exe mygame.exe" {
		t.Fatalf("gaming again: %s", got)
	}
	// With nothing selected gaming mode would do nothing.
	h.split("include")
	h.apply("everyday")
	if got := appNames(h.apply("gaming").Split.Apps); got != "test.exe "+discordApps {
		t.Fatalf("gaming with an empty list: %s", got)
	}
}

// Programs kept out of the VPN must not be the ones gaming mode sends
// through it.
func TestGamingModeKeepsExcludedProgramsOut(t *testing.T) {
	h := modeHarness{newGameHarness(t), t}
	h.split("exclude", "bank.exe")
	if got := appNames(h.apply("gaming").Split.Apps); got != "test.exe "+discordApps {
		t.Fatalf("gaming: %s", got)
	}
	h.split("include", "mygame.exe")
	st := h.apply("custom")
	if got := appNames(st.Split.Apps); got != "bank.exe" || st.Split.Mode != store.SplitExclude {
		t.Fatalf("after gaming: %s, %+v", got, st)
	}
	st = h.apply("everyday") // the list is not in use now, but still means the same
	if got := appNames(st.Split.Apps); got != "bank.exe" || st.Split.Mode != store.SplitOff {
		t.Fatalf("everyday: %s, %+v", got, st)
	}
	if got := appNames(h.apply("gaming").Split.Apps); got != "mygame.exe" {
		t.Fatalf("gaming again: %s", got)
	}
	if got := appNames(h.apply("everyday").Split.Apps); got != "bank.exe" {
		t.Fatalf("everyday again: %s", got)
	}
}

// Up to 1.0.0-beta.5 gaming mode had its own list, picked on the home page.
func TestSettingsOfSeparateGamingListAreJoined(t *testing.T) {
	start := func(settings string) modeHarness {
		dir := t.TempDir()
		for name, content := range map[string]string{"settings.json": settings, "cache/game-servers.json": testGames} {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return modeHarness{newHarnessWith(t, dir, Options{}), t}
	}
	const picked = `"apps":[{"kind":"exe","value":"C:\\g\\my.exe","label":"My"}]`

	// Updated while in gaming mode, with one game of the list routed and
	// Discord removed on the apps page.
	h := start(`{"mode":"gaming","gaming":{"gameId":"testgame","includeDiscord":true,` + picked + `},
		"split":{"mode":"include","apps":[{"kind":"exe","value":"C:\\g\\my.exe","label":"My"},{"kind":"name","value":"old.exe","preset":"game:old"}]},
		"beforeGaming":{"killSwitch":true,"split":{"mode":"include","apps":[{"kind":"name","value":"Telegram.exe"}]}}}`)
	st := h.core.Settings.Get()
	if got := appNames(st.Split.Apps); got != `C:\g\my.exe old.exe test.exe` || st.Split.Apps[1].Preset != "games" {
		t.Fatalf("in gaming mode: %s, %+v", got, st)
	}
	st = h.apply("everyday")
	if got := appNames(st.Split.Apps); got != `C:\g\my.exe old.exe test.exe Telegram.exe` || !st.KillSwitch {
		t.Fatalf("after gaming: %s, %+v", got, st)
	}

	// Updated in everyday mode, with a game picked earlier.
	h = start(`{"mode":"everyday","gaming":{"gameId":"testgame","includeDiscord":false,` + picked + `},"split":{"mode":"off","apps":[{"kind":"name","value":"Telegram.exe"}]}}`)
	if got := appNames(h.core.Settings.Get().Split.Apps); got != "Telegram.exe" {
		t.Fatalf("everyday: %s", got)
	}
	if got := appNames(h.apply("gaming").Split.Apps); got != `Telegram.exe C:\g\my.exe test.exe` {
		t.Fatalf("gaming: %s", got)
	}
}

// The mode on the home page must not promise what the user changed on the
// split tunnel page.
func TestOwnSplitRulesLeaveTheMode(t *testing.T) {
	h := newGameHarness(t)
	var st store.Settings
	apply := func(mode string) {
		h.call(t, "mode.apply", map[string]any{"mode": mode, "gaming": map[string]any{"gameId": "testgame"}}, &st)
	}
	split := func(mode string, iran bool) string {
		h.call(t, "settings.set", map[string]any{"split": map[string]any{"mode": mode, "apps": []map[string]string{{"kind": "name", "value": "a.exe"}}, "bypassIranIps": iran, "bypassIranDomains": iran}}, nil)
		return h.core.Settings.Get().Mode
	}
	apply("everyday")
	if m := split("off", true); m != store.ModeEveryday {
		t.Errorf("same routes: %s", m)
	}
	if m := split("off", false); m != store.ModeCustom {
		t.Errorf("Iranian sites through the VPN: %s", m)
	}
	apply("everyday")
	if m := split("include", true); m != store.ModeCustom {
		t.Errorf("only some programs: %s", m)
	}
	h.call(t, "settings.set", map[string]any{"killSwitch": true}, nil)
	apply("gaming")
	if m := split("include", false); m != store.ModeGaming {
		t.Errorf("another program next to the game: %s", m)
	}
	if m := split("off", true); m != store.ModeCustom || !h.core.Settings.Get().KillSwitch {
		t.Errorf("everything through the VPN: %s, kill switch %v", m, h.core.Settings.Get().KillSwitch)
	}
}

// Downloads go through the VPN when there is one, and directly when the VPN
// cannot reach the address.
func TestDownloadsPreferTheVPN(t *testing.T) {
	old := vpnDialTimeout
	vpnDialTimeout = time.Second
	t.Cleanup(func() { vpnDialTimeout = old })
	h := newGameHarness(t)
	srv := startServer(t)
	get := func(url string) (string, error) {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
		resp, err := h.core.opts.HTTPClient.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		return resp.Status, nil
	}
	var res ImportResult
	h.call(t, "profiles.import", ImportParams{Text: srv.ClientConfig}, &res)
	h.call(t, "tunnel.connect", idParam{res.Imported[0].ID}, nil)
	h.waitEvent(t, "status", 20*time.Second, has(`"state":"connected"`))
	if s, err := get("http://10.99.0.1/"); err != nil || s != "200 OK" {
		t.Fatalf("not through the VPN: %v %v", s, err)
	}
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer local.Close()
	if s, err := get(local.URL); err != nil || s != "200 OK" {
		t.Fatalf("no direct download: %v %v", s, err)
	}
}

// recordingDriver notes the settings and login of each connection.
type recordingDriver struct {
	tunnel.Driver
	mu   sync.Mutex
	reqs []*tunnel.Request
}

func (d *recordingDriver) Connect(ctx context.Context, req *tunnel.Request) (tunnel.Conn, error) {
	d.mu.Lock()
	d.reqs = append(d.reqs, req)
	d.mu.Unlock()
	return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "no tunnel here")
}

func (d *recordingDriver) wait(t *testing.T, what string, ok func(*tunnel.Request) bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		d.mu.Lock()
		n := len(d.reqs)
		found := n > 0 && ok(d.reqs[n-1])
		d.mu.Unlock()
		if found {
			return
		}
	}
	t.Fatalf("%s did not reach the connection", what)
}

// Changes reach a connection that is still trying, too.
func TestChangesReachAConnectingProfile(t *testing.T) {
	d := &recordingDriver{}
	h := newGameHarnessWith(t, Options{Driver: d})
	h.call(t, "settings.set", map[string]any{"failover": false}, nil)
	id := deadProfile(t, h, 2)
	h.call(t, "tunnel.connect", idParam{id}, nil)
	d.wait(t, "the first attempt", func(*tunnel.Request) bool { return true })

	h.call(t, "settings.set", map[string]any{"useCustomDns": true, "customDns": []string{"9.9.9.9"}}, nil)
	d.wait(t, "the DNS setting", func(r *tunnel.Request) bool { return r.Settings.UseCustomDNS })
	h.call(t, "settings.set", map[string]any{"split": map[string]any{"mode": "exclude", "apps": []map[string]string{{"kind": "name", "value": "x.exe"}}, "bypassIranIps": true}}, nil)
	d.wait(t, "the split tunnel", func(r *tunnel.Request) bool { return r.Settings.Split.Mode == store.SplitExclude })
	text := strings.Replace(plainWG, "DNS = 1.1.1.1", "DNS = 1.0.0.1", 1)
	h.call(t, "profiles.updateConfig", map[string]any{"id": id, "text": text}, nil)
	d.wait(t, "the new config", func(r *tunnel.Request) bool { return strings.Contains(r.Secret.Text, "1.0.0.1") })
}

// Two programs changing different settings at the same time both succeed.
func TestSettingsPatchesDoNotUndoEachOther(t *testing.T) {
	h := newHarness(t)
	for i := range 10 {
		var wg sync.WaitGroup
		for _, p := range []map[string]any{{"mtuOverride": 1300 + i}, {"theme": []string{"light", "dark"}[i%2]}, {"allowLan": i%2 == 0}} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = h.client.Call(context.Background(), "settings.set", p, nil)
			}()
		}
		wg.Wait()
		if s := h.core.Settings.Get(); s.MTUOverride != 1300+i || s.Theme != []string{"light", "dark"}[i%2] || s.AllowLAN != (i%2 == 0) {
			t.Fatalf("round %d: %+v", i, s)
		}
	}
}
