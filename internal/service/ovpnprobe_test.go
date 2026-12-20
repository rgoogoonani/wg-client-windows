package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/testutil/awgserver"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel/awg"
)

const testOVPN = `client
dev tun
proto udp
remote vpn.example.com 1194
auth-user-pass
<ca>
-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----
</ca>
`

// fakeProbeConn stands in for an OpenVPN test connection: it reaches the
// test server through a user space AmneziaWG tunnel.
type fakeProbeConn struct {
	*awg.NetTunnel
	closed func()
	once   sync.Once
}

func (f *fakeProbeConn) Snapshot() tunnel.Snapshot {
	s := f.NetTunnel.Snapshot()
	s.Up = true
	return s
}

func (f *fakeProbeConn) Close() error {
	f.once.Do(f.closed)
	return f.NetTunnel.Close()
}

// probeRecorder counts the OpenVPN test connections a harness starts.
type probeRecorder struct {
	mu                  sync.Mutex
	started, open, most int
	names               []string
}

func (r *probeRecorder) start(t *testing.T, wgText string) func(ctx context.Context, req *tunnel.Request) (tunnel.Conn, error) {
	return func(ctx context.Context, req *tunnel.Request) (tunnel.Conn, error) {
		wgText := wgText
		if req.Parsed.OVPN == nil || req.Secret.Username != "u" {
			return nil, fmt.Errorf("unexpected request %+v", req)
		}
		if strings.Contains(req.Name, "broken") {
			return nil, tunnel.Errorf(tunnel.CodeAuthFailed, "the username or password was not accepted")
		}
		// Every test connection gets its own server: two tunnels with one
		// key would take each other's replies (the server follows the
		// newest endpoint), which real OpenVPN connections never do.
		if wgText == "" {
			srv, err := awgserver.Start("127.0.0.1", awgserver.DefaultObfuscation, "10.99.0.0/24")
			if err != nil {
				return nil, err
			}
			t.Cleanup(srv.Close)
			wgText = srv.ClientConfig
		}
		p, err := config.Parse(wgText, nil)
		if err != nil {
			return nil, err
		}
		nt, err := awg.NewNetTunnel(ctx, p.WG, awg.NetTunnelOptions{})
		if err != nil {
			return nil, err
		}
		// OpenVPN reports "up" once the server answered.
		if err := warmUp(ctx, nt); err != nil {
			nt.Close()
			return nil, err
		}
		r.mu.Lock()
		r.started++
		r.open++
		r.most = max(r.most, r.open)
		r.names = append(r.names, req.Name)
		r.mu.Unlock()
		// Hold the slot a little so overlapping tests would show.
		time.Sleep(50 * time.Millisecond)
		return &fakeProbeConn{NetTunnel: nt, closed: func() {
			r.mu.Lock()
			r.open--
			r.mu.Unlock()
		}}, nil
	}
}

func TestOpenVPNProfilesAreTestedWithoutConnecting(t *testing.T) {
	rec := &probeRecorder{}
	h := newGameHarnessWith(t, Options{ProbeOVPN: rec.start(t, "")})

	var files []ImportFile
	for _, name := range []string{"ovpn-a", "ovpn-b", "ovpn-c", "ovpn-broken"} {
		files = append(files, ImportFile{Path: name + ".ovpn", Data: base64.StdEncoding.EncodeToString([]byte(strings.Replace(testOVPN, "vpn.example.com", name+".example.com", 1)))})
	}
	var res ImportResult
	h.call(t, "profiles.import", ImportParams{Files: files}, &res)
	if len(res.Imported) != 4 {
		t.Fatalf("imported %+v skipped %+v", res.Imported, res.Skipped)
	}
	ids := map[string]string{}
	for _, p := range res.Imported {
		ids[p.Name] = p.ID
		if err := h.core.Store.SetCredentials(p.ID, "u", "p", ""); err != nil {
			t.Fatal(err)
		}
	}

	// Test all: every OpenVPN profile is measured through the tunnel.
	h.call(t, "probe.run", map[string]any{}, nil)
	h.waitEvent(t, "probe", 60*time.Second, func(raw string) bool { return strings.Contains(raw, `"state":"done"`) })
	for name, id := range ids {
		r, ok := h.core.quality.get(id)
		if !ok {
			t.Fatalf("%s: no result", name)
		}
		if name == "ovpn-broken" {
			if r.OK || !strings.Contains(r.Error, "not accepted") {
				t.Fatalf("%s: %+v", name, r)
			}
			continue
		}
		if !r.OK || r.Kind != "real" || r.Quality == nil || !r.Quality.OK {
			t.Fatalf("%s: %+v quality %+v", name, r, r.Quality)
		}
	}

	// Game test: OpenVPN profiles are ranked like the others.
	h.call(t, "games.test", map[string]any{"gameId": "testgame", "regionId": "r1"}, nil)
	raw := h.waitEvent(t, "gametest", 60*time.Second, func(raw string) bool { return strings.Contains(raw, `"state":"done"`) })
	var ev struct {
		Data struct {
			Ranking GameRanking `json:"ranking"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &ev); err != nil {
		t.Fatal(err)
	}
	if len(ev.Data.Ranking.Entries) != 4 {
		t.Fatalf("ranking %+v", ev.Data.Ranking)
	}
	for _, e := range ev.Data.Ranking.Entries {
		broken := e.ProfileID == ids["ovpn-broken"]
		if broken != !e.Result.OK || (broken && e.ErrorCode != tunnel.CodeAuthFailed) || e.ErrorCode == "connect_required" {
			t.Fatalf("entry %+v", e)
		}
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.open != 0 || rec.started != 6 || rec.most > OVPNProbeSlots {
		t.Fatalf("test connections: started %d, still open %d, at most %d at once", rec.started, rec.open, rec.most)
	}
}
