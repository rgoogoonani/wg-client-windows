//go:build windows

package awg

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/sys/windows"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
	"github.com/rgoogoonani/wg-client-windows/internal/winnet"
)

// The local test server shares the machine with the client, so its
// packets never leave through the physical network. These tests use a
// real server on the internet (Cloudflare WARP, plain WireGuard) to cover
// what users see: the encrypted socket must leave through the physical
// interface while the tunnel or the capture adapter owns the routes.

func warpConfig(t *testing.T) *config.Parsed {
	t.Helper()
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatal(err)
	}
	priv[0] &= 248
	priv[31] = priv[31]&127 | 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"install_id": "", "fcm_token": "", "type": "PC", "locale": "en_US", "model": "PC",
		"key": base64.StdEncoding.EncodeToString(pub),
		"tos": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
	})
	req, _ := http.NewRequest("POST", "https://api.cloudflareclient.com/v0a2158/reg", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	req.Header.Set("CF-Client-Version", "a-6.10-2158")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		t.Skipf("WARP registration unavailable: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		t.Skipf("WARP registration refused: %s %s", resp.Status, raw)
	}
	var reg struct {
		Result *json.RawMessage `json:"result"`
	}
	_ = json.Unmarshal(raw, &reg)
	if reg.Result != nil {
		raw = *reg.Result
	}
	var r struct {
		Config struct {
			Peers []struct {
				PublicKey string `json:"public_key"`
				Endpoint  struct {
					V4   string `json:"v4"`
					Host string `json:"host"`
				} `json:"endpoint"`
			} `json:"peers"`
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
				} `json:"addresses"`
			} `json:"interface"`
		} `json:"config"`
	}
	if err := json.Unmarshal(raw, &r); err != nil || len(r.Config.Peers) == 0 || r.Config.Interface.Addresses.V4 == "" {
		t.Skipf("unexpected WARP registration: %v %s", err, raw)
	}
	p := r.Config.Peers[0]
	endpoint := "engage.cloudflareclient.com:2408"
	if h, _, err := net.SplitHostPort(p.Endpoint.V4); err == nil && h != "" {
		endpoint = net.JoinHostPort(h, "2408")
	}
	text := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/32
DNS = 1.1.1.1
MTU = 1280

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0
Endpoint = %s
PersistentKeepalive = 25
`, base64.StdEncoding.EncodeToString(priv[:]), r.Config.Interface.Addresses.V4, p.PublicKey, endpoint)
	parsed, err := config.Parse(text, nil)
	if err != nil {
		t.Fatalf("WARP config: %v\n%s", err, text)
	}
	t.Logf("WARP endpoint %s, address %s", endpoint, r.Config.Interface.Addresses.V4)
	return parsed
}

// warpTrace fetches Cloudflare's trace page by name (the system resolver
// and routes are used) and returns its warp= value.
func warpTrace(t *testing.T, timeout time.Duration) (string, error) {
	t.Helper()
	body, err := get(t, "https://www.cloudflare.com/cdn-cgi/trace", timeout)
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(body, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "warp="); ok {
			return v, nil
		}
	}
	return "", fmt.Errorf("no warp= line in %q", body)
}

// remoteHandshake triggers traffic until the tunnel has a handshake.
func remoteHandshake(c tunnel.Conn, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !c.Snapshot().LastHandshake.IsZero() {
			return true
		}
		d := net.Dialer{Timeout: 500 * time.Millisecond}
		if cn, err := d.Dial("tcp", "1.1.1.1:80"); err == nil {
			cn.Close()
		}
		time.Sleep(300 * time.Millisecond)
	}
	return false
}

// startRemote starts a tunnel to WARP. A fresh WARP registration often gets
// no reply to its handshakes at all, with and without our firewall, so more
// are tried, as long as this program's packets do get out.
func startRemote(t *testing.T, parsed *config.Parsed, start func(*config.Parsed) (tunnel.Conn, error)) tunnel.Conn {
	t.Helper()
	for try := 0; ; try++ {
		c, err := start(parsed)
		if err != nil {
			t.Fatal(err)
		}
		if remoteHandshake(c, 15*time.Second) {
			return c
		}
		// Tells a server that stays silent from a firewall that blocks us.
		idx, _, _ := winnet.DefaultInterface(windows.AF_INET)
		blocked := ownUDP(idx)
		t.Logf("no handshake: %+v; this program's own UDP to 1.1.1.1 past the tunnel: %v", c.Snapshot(), blocked)
		c.Close()
		if blocked != nil {
			t.Fatalf("the tunnel's own packets do not get out: %v", blocked)
		}
		if try == 3 {
			t.Fatal("no handshake with the remote server")
		}
		t.Log("no handshake; trying a new WARP registration")
		parsed = warpConfig(t)
	}
}

// ownUDP asks 1.1.1.1 for a name over the physical network, like the
// tunnel sends its packets.
func ownUDP(index uint32) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	c, err := (winnet.InterfaceDialer{Index: func() uint32 { return index }}).DialContext(ctx, "udp", "1.1.1.1:53")
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01")); err != nil {
		return err
	}
	_, err = c.Read(make([]byte, 512))
	return err
}

func remoteE2E(t *testing.T) *config.Parsed {
	t.Helper()
	if os.Getenv("WGC_E2E") != "1" {
		t.Skip("set WGC_E2E=1 to run end-to-end tests (needs administrator and wintun.dll)")
	}
	return warpConfig(t)
}

func TestE2ERemoteFullTunnel(t *testing.T) {
	parsed := remoteE2E(t)
	for _, kill := range []bool{false, true} {
		t.Run(fmt.Sprintf("killswitch=%v", kill), func(t *testing.T) {
			settings := store.DefaultSettings()
			settings.Split = store.SplitTunnel{Mode: store.SplitOff}
			settings.KillSwitch = kill
			req := &tunnel.Request{ProfileID: "warp", Name: "warp", Parsed: parsed, Settings: settings, Logf: t.Logf}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			ft := startRemote(t, parsed, func(p *config.Parsed) (tunnel.Conn, error) {
				req.Parsed, parsed = p, p // the next run starts with one that works
				return StartFullTunnel(ctx, req)
			})
			defer ft.Close()
			if w, err := warpTrace(t, 20*time.Second); err != nil || w != "on" {
				t.Fatalf("through the full tunnel: warp=%q %v", w, err)
			}
		})
	}
}

func TestE2ERemoteSplitTunnel(t *testing.T) {
	parsed := remoteE2E(t)
	old := selfPID
	selfPID = 0
	t.Cleanup(func() { selfPID = old })

	// Everyday defaults: every program through the VPN, Iranian sites
	// direct (this is what "All apps" with the Iran switches on runs).
	settings := store.DefaultSettings()
	req := &tunnel.Request{ProfileID: "warp", Name: "warp", Parsed: parsed, Settings: settings, Logf: t.Logf}
	if !req.NeedsSplitEngine() {
		t.Fatal("defaults should use the split engine")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var st *SplitTunnel
	startRemote(t, parsed, func(p *config.Parsed) (tunnel.Conn, error) {
		req.Parsed = p
		var err error
		st, err = StartSplitTunnel(ctx, req)
		return st, err
	})
	defer st.Close()
	if w, err := warpTrace(t, 20*time.Second); err != nil || w != "on" {
		t.Fatalf("all programs through the VPN: warp=%q %v", w, err)
	}

	// Only another program selected: this one goes direct (its DNS still
	// goes through the VPN).
	req.Settings.Split = store.SplitTunnel{Mode: store.SplitInclude, Apps: []store.AppRule{{Kind: "name", Value: "someothergame.exe"}}, BypassIranIPs: true}
	st.SetRules(req)
	if w, err := warpTrace(t, 20*time.Second); err != nil || w != "off" {
		t.Fatalf("unselected program directly: warp=%q %v", w, err)
	}
}
