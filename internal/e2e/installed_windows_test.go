package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/app"
	"github.com/rgoogoonani/wg-client-windows/internal/ipc"
	"github.com/rgoogoonani/wg-client-windows/internal/service"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
	"github.com/rgoogoonani/wg-client-windows/internal/testutil/awgserver"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
	"github.com/rgoogoonani/wg-client-windows/internal/winnet"
)

type machine struct {
	client *ipc.Client
	lab    string // address of the machine running tools/ci/ovpnlab
	// Two copies of curl.exe: programs that get different split rules.
	vpnApp, otherApp string
}

func (m *machine) call(t *testing.T, method string, params, out any) {
	t.Helper()
	if err := m.try(method, params, out); err != nil {
		t.Fatalf("%s: %v", method, err)
	}
}

func (m *machine) try(method string, params, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return m.client.Call(ctx, method, params, out)
}

// get fetches a page with one of the programs and returns "status body".
func get(program, url string) string {
	start := time.Now()
	out, err := exec.Command(program, "-s", "-m", "6", "-w", " %{http_code}", url).Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		why := map[int]string{6: "name not found", 7: "refused", 28: "no answer"}[exit.ExitCode()]
		return fmt.Sprintf("failed: %s (curl %d) after %v", why, exit.ExitCode(), time.Since(start).Round(100*time.Millisecond))
	} else if err != nil {
		return "failed: " + err.Error()
	}
	words := strings.Fields(string(out))
	body, code := strings.Join(words[:len(words)-1], " "), words[len(words)-1]
	if len(body) > 60 {
		body = body[:60] + "…"
	}
	return code + " " + body
}

// eventually retries: right after a change Windows needs a moment.
func eventually(t *testing.T, what, program, url string, good func(string) bool) {
	t.Helper()
	var got string
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		if got = get(program, url); good(got) {
			t.Logf("%s: %s", what, got)
			return
		}
	}
	t.Errorf("%s: %s", what, got)
}

func throughLab(network string) func(string) bool {
	return func(s string) bool { return strings.HasPrefix(s, "200 lab sees "+network) }
}

func realInternet(s string) bool {
	return !strings.HasPrefix(s, "failed") && !strings.Contains(s, "lab sees") && !strings.HasPrefix(s, "000")
}

func unreachable(s string) bool { return strings.HasPrefix(s, "failed") }

func (m *machine) waitState(t *testing.T, want tunnel.State, timeout time.Duration) tunnel.Status {
	t.Helper()
	var s tunnel.Status
	for end := time.Now().Add(timeout); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		m.call(t, "status.get", nil, &s)
		if s.State == want {
			return s
		}
	}
	t.Fatalf("state is %s, want %s: %+v", s.State, want, s)
	return s
}

func (m *machine) connect(t *testing.T, id string) {
	t.Helper()
	m.call(t, "tunnel.connect", map[string]string{"id": id}, nil)
	m.waitState(t, tunnel.StateConnected, 60*time.Second)
}

func (m *machine) disconnect(t *testing.T) {
	t.Helper()
	m.call(t, "tunnel.disconnect", nil, nil)
	m.waitState(t, tunnel.StateDisconnected, 30*time.Second)
}

func (m *machine) settings(t *testing.T, killSwitch bool, split store.SplitTunnel) {
	t.Helper()
	if split.Apps == nil {
		split.Apps = []store.AppRule{}
	}
	m.call(t, "settings.set", map[string]any{"killSwitch": killSwitch, "split": split, "autoReconnect": true, "failover": false}, nil)
}

func (m *machine) labGet(t *testing.T, path string) string {
	t.Helper()
	c := http.Client{Timeout: 10 * time.Second}
	resp, err := c.Get("http://" + m.lab + ":8081" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lab %s: %s %s", path, resp.Status, b)
	}
	return string(b)
}

func (m *machine) add(t *testing.T, name, text string) string {
	t.Helper()
	var res service.ImportResult
	m.call(t, "profiles.import", service.ImportParams{Text: text}, &res)
	if len(res.Imported) != 1 {
		t.Fatalf("importing %s: %+v", name, res)
	}
	id := res.Imported[0].ID
	m.call(t, "profiles.update", map[string]string{"id": id, "name": name}, nil)
	return id
}

func setup(t *testing.T) *machine {
	lab := os.Getenv("WGC_LAB")
	if lab == "" {
		t.Skip("set WGC_LAB to the address of a machine running tools/ci/ovpnlab (needs the installed program)")
	}
	m := &machine{client: ipc.NewClient(ipc.Dialer(app.PipeName)), lab: lab}
	dir := t.TempDir()
	curl, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe"))
	if err != nil {
		t.Fatal(err)
	}
	m.vpnApp, m.otherApp = filepath.Join(dir, "vpn-app.exe"), filepath.Join(dir, "other-app.exe")
	for _, p := range []string{m.vpnApp, m.otherApp} {
		if err := os.WriteFile(p, curl, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if got := get(m.otherApp, "http://1.1.1.1/"); !realInternet(got) {
		t.Fatalf("no internet before the test: %s", got)
	}
	t.Cleanup(func() {
		_ = m.try("tunnel.disconnect", nil, nil)
		if t.Failed() {
			var logs json.RawMessage
			_ = m.try("logs.get", nil, &logs)
			var lines []json.RawMessage
			if json.Unmarshal(logs, &lines) != nil {
				t.Logf("service log: %s", logs)
			}
			for _, l := range lines {
				t.Logf("service: %s", l)
			}
		}
	})
	return m
}

// splitModes are the ways to send only some programs through the VPN.
func (m *machine) splitModes() map[string]store.SplitTunnel {
	exe := func(p string) []store.AppRule { return []store.AppRule{{Kind: "exe", Value: p}} }
	return map[string]store.SplitTunnel{
		"only the chosen": {Mode: store.SplitInclude, Apps: exe(m.vpnApp)},
		"all but chosen":  {Mode: store.SplitExclude, Apps: exe(m.otherApp)},
	}
}

// others checks a program that does not use the VPN.
func (m *machine) others(t *testing.T, split store.SplitTunnel) {
	t.Helper()
	eventually(t, "other program, address", m.otherApp, "http://1.1.1.1/", realInternet)
	eventually(t, "other program, name", m.otherApp, "http://public.test/", realInternet)
	if split.Mode == store.SplitInclude {
		// The test servers' DNS does not know this one.
		eventually(t, "other program, name the VPN does not know", m.otherApp, "http://www.gstatic.com/generate_204", func(s string) bool { return strings.HasPrefix(s, "204") })
	}
}

func TestInstalledOpenVPN(t *testing.T) {
	m := setup(t)
	udp := m.add(t, "udp", m.labGet(t, "/udp.ovpn"))
	login := m.add(t, "login", m.labGet(t, "/login.ovpn"))

	off := store.SplitTunnel{Mode: store.SplitOff}
	step := func(name string, fn func(t *testing.T)) {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			defer func() { t.Logf("took %s", time.Since(start).Round(time.Second)) }()
			fn(t)
			m.disconnect(t)
			eventually(t, "internet after disconnecting", m.vpnApp, "http://1.1.1.1/", realInternet)
		})
	}

	step("everything", func(t *testing.T) {
		m.settings(t, false, off)
		m.connect(t, udp)
		eventually(t, "address", m.vpnApp, "http://1.1.1.1/", throughLab("10.98.1."))
		eventually(t, "name", m.otherApp, "http://lab.test/", throughLab("10.98.1."))
		s := m.waitState(t, tunnel.StateConnected, time.Second)
		if s.Rx == 0 || s.Tx == 0 {
			t.Errorf("no usage counted: %+v", s)
		}
	})

	step("kill switch while the server is away", func(t *testing.T) {
		m.settings(t, true, off)
		m.connect(t, udp)
		eventually(t, "before", m.vpnApp, "http://1.1.1.1/", throughLab("10.98.1."))
		m.labGet(t, "/down?server=udp&for=25s")
		for end := time.Now().Add(22 * time.Second); time.Now().Before(end); {
			if got := get(m.vpnApp, "http://1.1.1.1/"); !unreachable(got) && !strings.Contains(got, "lab sees") {
				t.Fatalf("traffic left around the VPN: %s", got)
			}
		}
		m.waitState(t, tunnel.StateConnected, 60*time.Second)
		eventually(t, "after", m.vpnApp, "http://1.1.1.1/", throughLab("10.98.1."))
	})

	for name, split := range m.splitModes() {
		step(name, func(t *testing.T) {
			m.settings(t, false, split)
			m.connect(t, udp)
			eventually(t, "VPN program, address", m.vpnApp, "http://1.1.1.1/", throughLab("10.98.1."))
			eventually(t, "VPN program, name", m.vpnApp, "http://lab.test/", throughLab("10.98.1."))
			m.others(t, split)
		})
	}

	step("everything but Iran", func(t *testing.T) {
		m.settings(t, false, store.SplitTunnel{Mode: store.SplitOff, BypassIranDomains: true, BypassIranIPs: true})
		m.connect(t, udp)
		eventually(t, "address", m.vpnApp, "http://1.1.1.1/", throughLab("10.98.1."))
		eventually(t, "name", m.otherApp, "http://lab.test/", throughLab("10.98.1."))
	})

	step("login over TCP", func(t *testing.T) {
		m.settings(t, false, off)
		m.call(t, "profiles.setCredentials", map[string]string{"id": login, "username": "alice", "password": "wrong"}, nil)
		m.call(t, "tunnel.connect", map[string]string{"id": login}, nil)
		if s := m.waitState(t, tunnel.StateError, 60*time.Second); s.ErrorCode != tunnel.CodeAuthFailed {
			t.Errorf("a wrong password is reported as %q (%s)", s.ErrorCode, s.Error)
		}
		m.call(t, "profiles.setCredentials", map[string]string{"id": login, "username": "alice", "password": `p@ss "w0rd\`}, nil)
		m.connect(t, login)
		eventually(t, "address", m.vpnApp, "http://1.1.1.1/", throughLab("10.98.2."))
	})

	step("test without connecting", func(t *testing.T) {
		results := map[string]service.ProbeResult{}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			done <- m.client.Events(ctx, func(raw json.RawMessage) {
				var ev struct {
					Type string
					Data service.ProbeResult
				}
				if json.Unmarshal(raw, &ev) == nil && ev.Type == "probe" && ev.Data.ID != "" {
					results[ev.Data.ID] = ev.Data
					if len(results) == 2 {
						cancel()
					}
				}
			})
		}()
		time.Sleep(time.Second)
		m.call(t, "probe.run", map[string]any{"ids": []string{udp, login}}, nil)
		// The computer's own traffic is left alone meanwhile.
		for range 5 {
			if got := get(m.vpnApp, "http://1.1.1.1/"); !realInternet(got) {
				t.Errorf("the test changed the computer's internet: %s", got)
			}
			time.Sleep(time.Second)
		}
		<-done
		for name, id := range map[string]string{"udp": udp, "login": login} {
			if r, ok := results[id]; !ok || !r.OK || r.Quality == nil || !r.Quality.OK {
				b, _ := json.Marshal(r)
				t.Errorf("%s: %s", name, b)
			}
		}
	})
}

func TestInstalledAmneziaWG(t *testing.T) {
	m := setup(t)
	_, local, _, err := winnet.DefaultGateway4()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := awgserver.Start(local.String(), awgserver.DefaultObfuscation, "0.0.0.0/0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	awgserver.DNSNames["public.test."] = netip.MustParseAddr("1.1.1.1")
	id := m.add(t, "awg", srv.ClientConfig)
	inside := func(s string) bool { return s == "200 "+awgserver.Body }
	const web, name = "http://10.99.0.1/", "http://game.test/"

	step := func(title string, killSwitch bool, split store.SplitTunnel, fn func(t *testing.T)) {
		t.Run(title, func(t *testing.T) {
			m.settings(t, killSwitch, split)
			m.connect(t, id)
			eventually(t, "VPN program, address", m.vpnApp, web, inside)
			eventually(t, "VPN program, name", m.vpnApp, name, inside)
			fn(t)
			m.disconnect(t)
			eventually(t, "internet after disconnecting", m.vpnApp, "http://1.1.1.1/", realInternet)
		})
	}
	// The test server leads nowhere but to itself.
	for _, killSwitch := range []bool{false, true} {
		step(fmt.Sprintf("everything, kill switch %v", killSwitch), killSwitch, store.SplitTunnel{Mode: store.SplitOff}, func(t *testing.T) {
			if got := get(m.otherApp, "http://1.1.1.1/"); !unreachable(got) {
				t.Errorf("traffic went around the VPN: %s", got)
			}
		})
	}
	for title, split := range m.splitModes() {
		step(title, false, split, func(t *testing.T) {
			m.others(t, split)
			if got := get(m.otherApp, web); !unreachable(got) {
				t.Errorf("the other program got into the VPN: %s", got)
			}
		})
	}
	step("everything but Iran", false, store.SplitTunnel{Mode: store.SplitOff, BypassIranDomains: true, BypassIranIPs: true}, func(t *testing.T) {
		if got := get(m.otherApp, "http://1.1.1.1/"); !unreachable(got) {
			t.Errorf("traffic went around the VPN: %s", got)
		}
	})

	if update := os.Getenv("WGC_UPDATE"); update != "" {
		// As the app does it: the setup stops the service and starts the new one.
		step("update while connected", true, store.SplitTunnel{Mode: store.SplitOff}, func(t *testing.T) {
			before := m.waitState(t, tunnel.StateConnected, time.Second)
			var resumes bool
			if m.call(t, "app.prepareUpdate", map[string]any{}, &resumes); !resumes {
				t.Fatal("the service will not connect again")
			}
			if out, err := exec.Command(update, "/UPDATE").CombinedOutput(); err != nil {
				t.Fatalf("setup: %v %s", err, out)
			}
			for end := time.Now().Add(30 * time.Second); m.try("status.get", nil, nil) != nil && time.Now().Before(end); {
				time.Sleep(200 * time.Millisecond)
			}
			after := m.waitState(t, tunnel.StateConnected, 60*time.Second)
			if !after.Since.After(before.Since) {
				t.Errorf("connected since %v, before the update since %v", after.Since, before.Since)
			}
			eventually(t, "VPN program after the update", m.vpnApp, web, inside)
			if got := get(m.otherApp, "http://1.1.1.1/"); !unreachable(got) {
				t.Errorf("traffic went around the VPN: %s", got)
			}
		})
	}

	var apps json.RawMessage
	m.call(t, "stats.apps", map[string]any{"id": id, "days": 1}, &apps)
	if !strings.Contains(strings.ToLower(string(apps)), "vpn-app") {
		t.Errorf("usage per program does not list the program: %s", apps)
	}
}
