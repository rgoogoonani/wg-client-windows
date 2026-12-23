package service

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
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

// Gaming mode takes over the split tunnel and the kill switch; leaving it
// brings the user's own back.
func TestGamingModeGivesSettingsBack(t *testing.T) {
	h := newGameHarness(t)
	var st store.Settings
	h.call(t, "settings.set", map[string]any{"killSwitch": true, "split": map[string]any{"mode": "off", "apps": []map[string]string{{"kind": "name", "value": "bank.exe"}}, "bypassIranIps": true}}, &st)
	gaming := map[string]any{"mode": "gaming", "gaming": map[string]any{"gameId": "testgame"}}
	h.call(t, "mode.apply", gaming, &st)
	h.call(t, "mode.apply", gaming, &st) // changing the game is not entering again
	if st.KillSwitch || st.Split.Mode != store.SplitInclude {
		t.Fatalf("gaming: %+v", st)
	}
	h.call(t, "mode.apply", map[string]any{"mode": "everyday"}, nil)
	st = h.core.Settings.Get()
	if !st.KillSwitch || len(st.Split.Apps) != 1 || st.Split.Apps[0].Value != "bank.exe" || st.BeforeGaming != nil {
		t.Fatalf("after gaming: %+v", st)
	}
}

// The mode on the home page must not promise what the user changed on the
// apps page.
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
