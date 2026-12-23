package service

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
	"github.com/rgoogoonani/wg-client-windows/internal/ipc"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
	"github.com/rgoogoonani/wg-client-windows/internal/testutil/awgserver"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel/awg"
)

type harness struct {
	core   *Core
	client *ipc.Client
	dir    string

	mu     sync.Mutex
	events []Event
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessWith(t, t.TempDir(), Options{})
}

func newHarnessWith(t *testing.T, dir string, opts Options) *harness {
	t.Helper()
	opts.DataDir = dir
	opts.Protector = store.NopProtector{}
	if opts.Driver == nil {
		opts.Driver = &awg.NetDriver{}
	}
	opts.IPInfo = func(ctx context.Context, c tunnel.Conn) (string, string, time.Duration, error) {
		return "203.0.113.7", "DE", 42 * time.Millisecond, nil
	}
	core, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	core.Start()
	sock := ipc.LocalAddress(dir)
	ln, err := ipc.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = ipc.Serve(ctx, ln, core, core.Bus)
	}()
	h := &harness{core: core, client: ipc.NewClient(ipc.Dialer(sock)), dir: dir}
	evCtx, evCancel := context.WithCancel(context.Background())
	evDone := make(chan struct{})
	go func() {
		defer close(evDone)
		_ = h.client.Events(evCtx, func(raw json.RawMessage) {
			var e Event
			if json.Unmarshal(raw, &e) == nil {
				h.mu.Lock()
				h.events = append(h.events, Event{Type: e.Type, Data: json.RawMessage(raw)})
				h.mu.Unlock()
			}
		})
	}()
	t.Cleanup(func() {
		evCancel()
		<-evDone
		cancel()
		<-served
		core.Stop()
	})
	// Wait until the event stream is attached so tests do not miss events.
	deadline := time.Now().Add(3 * time.Second)
	for {
		core.Bus.mu.Lock()
		n := len(core.Bus.subs)
		core.Bus.mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return h
}

func (h *harness) call(t *testing.T, method string, params, out any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := h.client.Call(ctx, method, params, out); err != nil {
		t.Fatalf("%s: %v", method, err)
	}
}

// waitEvent waits for an event of the given type whose raw JSON satisfies ok.
func (h *harness) waitEvent(t *testing.T, typ string, timeout time.Duration, ok func(raw string) bool) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		h.mu.Lock()
		for _, e := range h.events {
			raw := string(e.Data.(json.RawMessage))
			if e.Type == typ && ok(raw) {
				h.mu.Unlock()
				return raw
			}
		}
		h.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %q event", typ)
	return ""
}

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func startServer(t *testing.T) *awgserver.Server {
	t.Helper()
	srv, err := awgserver.Start("127.0.0.1", awgserver.DefaultObfuscation, "10.99.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return srv
}

const plainWG = `[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.0.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
AllowedIPs = 0.0.0.0/0
Endpoint = 192.0.2.1:51820
`

func TestImportExportAndSettingsOverIPC(t *testing.T) {
	h := newHarness(t)
	srv := startServer(t)

	var info map[string]any
	h.call(t, "app.info", nil, &info)
	if info["name"] != "Green Ping Client" {
		t.Fatalf("app.info = %v", info)
	}

	archive := zipOf(t, map[string]string{
		"servers/germany.conf": srv.ClientConfig,
		"servers/plain.conf":   plainWG,
		"servers/readme.txt":   "nothing to see here",
		"servers/broken.conf":  "[Interface]\nAddress = 10.0.0.2/32\n",
	})
	var res ImportResult
	h.call(t, "profiles.import", ImportParams{Files: []ImportFile{{Path: "backup.zip", Data: base64.StdEncoding.EncodeToString(archive)}}}, &res)
	if len(res.Imported) != 2 {
		t.Fatalf("imported %d, skipped %+v", len(res.Imported), res.Skipped)
	}
	if len(res.Skipped) != 2 {
		t.Fatalf("expected readme.txt and broken.conf to be reported, got %+v", res.Skipped)
	}
	h.waitEvent(t, "profiles", 2*time.Second, func(string) bool { return true })

	// Importing the same archive again only reports duplicates.
	h.call(t, "profiles.import", ImportParams{Files: []ImportFile{{Path: "backup.zip", Data: base64.StdEncoding.EncodeToString(archive)}}}, &res)
	if len(res.Imported) != 0 || res.Duplicates != 2 {
		t.Fatalf("re-import: %d imported, %d duplicates", len(res.Imported), res.Duplicates)
	}

	var list []ProfileView
	h.call(t, "profiles.list", nil, &list)
	if len(list) != 2 {
		t.Fatalf("list has %d profiles", len(list))
	}
	names := []string{list[0].Name, list[1].Name}
	if !(contains(names, "germany") && contains(names, "plain")) {
		t.Fatalf("names = %v", names)
	}
	var awgID string
	for _, p := range list {
		if p.Name == "germany" {
			awgID = p.ID
			if p.Protocol != "amneziawg" {
				t.Fatalf("protocol = %s", p.Protocol)
			}
		}
	}

	// Rename, favourite and quota.
	var prof store.Profile
	h.call(t, "profiles.update", map[string]any{"id": awgID, "name": "Germany\tfast", "favorite": true, "quota": map[string]any{"limitBytes": 10 << 30, "period": "month", "resetDay": 40}}, &prof)
	if prof.Name != "Germany fast" || !prof.Favorite || prof.Quota == nil || prof.Quota.ResetDay != 1 {
		t.Fatalf("update = %+v quota=%+v", prof, prof.Quota)
	}

	// Validation of pasted text.
	var val map[string]any
	h.call(t, "profiles.validate", map[string]string{"text": "garbage"}, &val)
	if val["ok"] != false {
		t.Fatalf("validate garbage = %v", val)
	}

	// Settings patch keeps the other fields.
	var st store.Settings
	h.call(t, "settings.get", nil, &st)
	if st.Language != "fa" || !st.AutoReconnect {
		t.Fatalf("defaults = %+v", st)
	}
	h.call(t, "settings.set", map[string]any{"language": "en", "killSwitch": true}, &st)
	if st.Language != "en" || !st.KillSwitch || !st.AutoReconnect || st.Theme != "dark" {
		t.Fatalf("after patch = %+v", st)
	}
	h.waitEvent(t, "settings", 2*time.Second, func(raw string) bool { return strings.Contains(raw, `"language":"en"`) })

	// Unknown methods and bad ids return coded errors.
	err := h.client.Call(context.Background(), "nope", nil, nil)
	var ie *ipc.Error
	if err == nil || !asIPC(err, &ie) || ie.Code != "unknown_method" {
		t.Fatalf("unknown method err = %v", err)
	}
	err = h.client.Call(context.Background(), "profiles.get", map[string]string{"id": "missing"}, nil)
	if err == nil || !asIPC(err, &ie) || ie.Code != "not_found" {
		t.Fatalf("missing profile err = %v", err)
	}

	// Export everything and import it into a fresh service.
	var exp Export
	h.call(t, "profiles.export", map[string]any{"ids": []string{}}, &exp)
	if !strings.HasSuffix(exp.Name, ".zip") || exp.Count != 2 {
		t.Fatalf("export = %v", exp)
	}
	data, _ := base64.StdEncoding.DecodeString(exp.Data)
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, f := range zr.File {
		files = append(files, f.Name)
	}
	if len(files) != 2 || !contains(files, "Germany fast.conf") {
		t.Fatalf("export files = %v", files)
	}
	h2 := newHarness(t)
	h2.call(t, "profiles.import", ImportParams{Files: []ImportFile{{Path: exp.Name, Data: exp.Data}}}, &res)
	if len(res.Imported) != 2 {
		t.Fatalf("restore imported %d (%+v)", len(res.Imported), res.Skipped)
	}

	// A single profile is saved as its own config file.
	h.call(t, "profiles.export", map[string]any{"ids": []string{awgID}}, &exp)
	if data, _ = base64.StdEncoding.DecodeString(exp.Data); exp.Name != "Germany fast.conf" || !strings.HasPrefix(string(data), "[Interface]") {
		t.Fatalf("export = %s %q", exp.Name, data)
	}

	// Delete.
	h.call(t, "profiles.delete", map[string]any{"ids": []string{awgID}}, nil)
	h.call(t, "profiles.list", nil, &list)
	if len(list) != 1 {
		t.Fatalf("after delete %d profiles", len(list))
	}
}

func TestConnectProbeAndStatsOverIPC(t *testing.T) {
	oldTargets := InternetTargets
	InternetTargets = []gameping.Target{{Host: "10.99.0.1", ICMP: true}}
	defer func() { InternetTargets = oldTargets }()
	h := newHarness(t)
	srv := startServer(t)

	var res ImportResult
	h.call(t, "profiles.import", ImportParams{Text: srv.ClientConfig}, &res)
	if len(res.Imported) != 1 {
		t.Fatalf("import: %+v", res)
	}
	id := res.Imported[0].ID

	// Probe all profiles through a temporary tunnel.
	old := ProbeURL
	ProbeURL = "http://" + srv.ServerAddr.String() + "/"
	defer func() { ProbeURL = old }()
	h.call(t, "probe.run", map[string]any{}, nil)
	raw := h.waitEvent(t, "probe", 20*time.Second, func(raw string) bool { return strings.Contains(raw, `"id":"`+id+`"`) })
	if !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("probe result: %s", raw)
	}
	h.waitEvent(t, "probe", 5*time.Second, func(raw string) bool { return strings.Contains(raw, `"state":"done"`) })

	// Connect and wait for the connected state.
	var st tunnel.Status
	h.call(t, "tunnel.connect", map[string]string{"id": id}, &st)
	h.waitEvent(t, "status", 20*time.Second, func(raw string) bool { return strings.Contains(raw, `"state":"connected"`) })

	// Push traffic through the active connection.
	client := &http.Client{Transport: &http.Transport{DialContext: h.core.Manager.DialContext}, Timeout: 15 * time.Second}
	resp, err := client.Get("http://" + srv.ServerAddr.String() + "/big")
	if err != nil {
		t.Fatal(err)
	}
	n, _ := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if n != 2<<20 {
		t.Fatalf("downloaded %d", n)
	}
	// Wait for the monitor to account the traffic.
	deadline := time.Now().Add(10 * time.Second)
	for {
		h.call(t, "status.get", nil, &st)
		if st.Rx >= 2<<20 || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if st.State != tunnel.StateConnected || st.Rx < 2<<20 || st.PublicIP != "203.0.113.7" {
		t.Fatalf("status = %+v", st)
	}
	h.call(t, "tunnel.disconnect", nil, &st)
	h.waitEvent(t, "status", 10*time.Second, func(raw string) bool { return strings.Contains(raw, `"state":"disconnected"`) })

	var sum map[string]map[string]uint64
	h.call(t, "stats.summary", map[string]string{"id": id}, &sum)
	if sum["today"]["rx"] < 2<<20 {
		t.Fatalf("summary = %v", sum)
	}
	var list []ProfileView
	h.call(t, "profiles.list", nil, &list)
	if list[0].Today < 2<<20 {
		t.Fatalf("profile today = %d", list[0].Today)
	}
	var settings store.Settings
	h.call(t, "settings.get", nil, &settings)
	if settings.LastProfileID != id {
		t.Fatalf("last profile = %q", settings.LastProfileID)
	}
}

func TestSubscriptions(t *testing.T) {
	h := newHarness(t)
	body := base64.StdEncoding.EncodeToString([]byte(plainWG))
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()

	var out struct {
		Subscription Subscription `json:"subscription"`
		Added        int          `json:"added"`
	}
	h.call(t, "subscriptions.add", map[string]string{"url": srv.URL + "/sub"}, &out)
	if out.Added != 1 || out.Subscription.Count != 1 {
		t.Fatalf("add = %+v", out)
	}
	var list []ProfileView
	h.call(t, "profiles.list", nil, &list)
	if len(list) != 1 || list[0].SubscriptionID != out.Subscription.ID || list[0].Group == "" {
		t.Fatalf("list = %+v", list)
	}
	firstID := list[0].ID

	// The provider adds a second server: the first keeps its identity.
	second := strings.Replace(plainWG, "192.0.2.1", "192.0.2.2", 1)
	mu.Lock()
	body = zipBase64(t, map[string]string{"a.conf": plainWG, "b.conf": second})
	mu.Unlock()
	h.call(t, "subscriptions.refresh", map[string]string{"id": out.Subscription.ID}, &out)
	h.call(t, "profiles.list", nil, &list)
	if len(list) != 2 || out.Added != 1 {
		t.Fatalf("after refresh: %d profiles, added %d", len(list), out.Added)
	}
	found := false
	for _, p := range list {
		found = found || p.ID == firstID
	}
	if !found {
		t.Fatal("refresh replaced an unchanged profile")
	}

	// The provider removes the first server.
	mu.Lock()
	body = second
	mu.Unlock()
	h.call(t, "subscriptions.refresh", map[string]string{"id": out.Subscription.ID}, &out)
	h.call(t, "profiles.list", nil, &list)
	if len(list) != 1 || list[0].ID == firstID {
		t.Fatalf("after removal: %+v", list)
	}

	// The provider renews the keys: usage, star and name stay with the profile.
	secondID := list[0].ID
	h.call(t, "profiles.update", map[string]any{"id": secondID, "name": "mine", "favorite": true}, nil)
	mu.Lock()
	body = "# b\n" + strings.Replace(second, "DNS = 1.1.1.1", "DNS = 9.9.9.9", 1)
	mu.Unlock()
	h.call(t, "subscriptions.refresh", map[string]string{"id": out.Subscription.ID}, &out)
	h.call(t, "profiles.list", nil, &list)
	if len(list) != 1 || list[0].ID != secondID || list[0].Name != "mine" || !list[0].Favorite || out.Added != 0 {
		t.Fatalf("after new keys: added %d, %+v", out.Added, list)
	}
	var got struct{ Text string }
	h.call(t, "profiles.get", map[string]string{"id": secondID}, &got)
	if !strings.Contains(got.Text, "9.9.9.9") {
		t.Fatalf("the config was not renewed: %s", got.Text)
	}

	// Bad links are rejected with a code.
	err := h.client.Call(context.Background(), "subscriptions.add", map[string]string{"url": "ftp://x"}, nil)
	var ie *ipc.Error
	if err == nil || !asIPC(err, &ie) || ie.Code != "bad_url" {
		t.Fatalf("bad url err = %v", err)
	}

	h.call(t, "subscriptions.delete", map[string]any{"id": out.Subscription.ID, "deleteProfiles": true}, nil)
	h.call(t, "profiles.list", nil, &list)
	if len(list) != 0 {
		t.Fatalf("profiles left after deleting subscription: %d", len(list))
	}
}

func zipBase64(t *testing.T, files map[string]string) string {
	// A zip served raw (not base64) is also accepted; serve it raw here.
	return string(zipOf(t, files))
}

func TestParseSubscriptionBody(t *testing.T) {
	cases := map[string]int{
		plainWG: 1,
		base64.StdEncoding.EncodeToString([]byte(plainWG)):                       1,
		base64.RawURLEncoding.EncodeToString([]byte(plainWG + "\n\n" + plainWG)): 2, // one below the other
		"": 0,
	}
	for in, want := range cases {
		res := ParseSubscriptionBody([]byte(in))
		if len(res.Items) != want {
			t.Errorf("ParseSubscriptionBody(%.20q) = %d items, want %d", in, len(res.Items), want)
		}
	}
}

func TestWithInlineCredentials(t *testing.T) {
	in := "client\nremote a 1194\nauth-user-pass\r\ndev tun\n"
	got := withInlineCredentials(in, "u", "p")
	if strings.Count(got, "auth-user-pass") != 2 || !strings.HasSuffix(got, "<auth-user-pass>\nu\np\n</auth-user-pass>\n") {
		t.Fatalf("got %q", got)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func asIPC(err error, target **ipc.Error) bool {
	e, ok := err.(*ipc.Error)
	if ok {
		*target = e
	}
	return ok
}
