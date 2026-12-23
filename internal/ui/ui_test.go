package ui

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/app"
	"github.com/rgoogoonani/wg-client-windows/internal/ipc"
)

type fakeService struct {
	mu     sync.Mutex
	down   bool
	events chan json.RawMessage
}

func (f *fakeService) CallRaw(ctx context.Context, method string, params json.RawMessage) (json.RawMessage, error) {
	f.mu.Lock()
	down := f.down
	f.mu.Unlock()
	if down {
		return nil, ipc.ErrServiceUnavailable
	}
	switch method {
	case "app.info":
		return json.RawMessage(`{"name":"WG Client"}`), nil
	case "echo":
		return params, nil
	case "settings.get":
		return json.RawMessage(`{"checkUpdates":true}`), nil
	}
	return nil, &ipc.Error{Code: "not_found", Message: "no such method"}
}

func (f *fakeService) Events(ctx context.Context, fn func(json.RawMessage)) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ev, ok := <-f.events:
			if !ok {
				return io.EOF
			}
			fn(ev)
		}
	}
}

func decode(t *testing.T, s string) envelope {
	t.Helper()
	var e envelope
	if err := json.Unmarshal([]byte(s), &e); err != nil {
		t.Fatalf("%v: %s", err, s)
	}
	return e
}

func TestBridgeCall(t *testing.T) {
	svc := &fakeService{events: make(chan json.RawMessage)}
	b := NewBridge(svc)
	b.Handle("ui.hello", func(ctx context.Context, p json.RawMessage) (any, error) {
		var in struct{ Name string }
		_ = json.Unmarshal(p, &in)
		return map[string]string{"hi": in.Name}, nil
	})
	b.Handle("ui.fail", func(ctx context.Context, p json.RawMessage) (any, error) {
		return nil, CodedError("cancelled", "the user cancelled")
	})
	if e := decode(t, b.Call("ui.hello", `{"Name":"reza"}`)); string(e.Result) != `{"hi":"reza"}` {
		t.Fatalf("%+v", e)
	}
	if e := decode(t, b.Call("echo", `{"a":1}`)); string(e.Result) != `{"a":1}` {
		t.Fatalf("%+v", e)
	}
	if e := decode(t, b.Call("missing", "")); e.Error == nil || e.Error.Code != "not_found" {
		t.Fatalf("%+v", e)
	}
	if e := decode(t, b.Call("ui.fail", "")); e.Error == nil || e.Error.Code != "cancelled" {
		t.Fatalf("%+v", e)
	}
	if e := decode(t, b.Call("ui.nothing", "")); e.Error == nil || e.Error.Code != "not_found" {
		t.Fatalf("%+v", e)
	}
	svc.down = true
	if e := decode(t, b.Call("echo", "{}")); e.Error == nil || e.Error.Code != "service_unavailable" {
		t.Fatalf("%+v", e)
	}
}

func TestBridgeEvents(t *testing.T) {
	svc := &fakeService{events: make(chan json.RawMessage)}
	b := NewBridge(svc)
	var seen []string
	var mu sync.Mutex
	b.OnEvent = func(typ string, data json.RawMessage) {
		mu.Lock()
		seen = append(seen, typ)
		mu.Unlock()
	}
	ch, cancel := b.Subscribe()
	defer cancel()
	if got := string(<-ch); got != `{"data":{"up":false},"type":"service"}` {
		t.Fatalf("first event %s", got)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go b.Run(ctx)
	next := func() string {
		select {
		case m := <-ch:
			return string(m)
		case <-time.After(5 * time.Second):
			t.Fatal("no event")
		}
		return ""
	}
	if got := next(); !strings.Contains(got, `"up":true`) {
		t.Fatalf("got %s", got)
	}
	svc.events <- json.RawMessage(`{"type":"status","data":{"state":"connected"}}`)
	if got := next(); !strings.Contains(got, `"connected"`) {
		t.Fatalf("got %s", got)
	}
	// The service goes away: the UI hears about it.
	svc.mu.Lock()
	svc.down = true
	svc.mu.Unlock()
	close(svc.events)
	if got := next(); !strings.Contains(got, `"up":false`) {
		t.Fatalf("got %s", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(seen, ",") != "service,status,service" {
		t.Fatalf("OnEvent saw %v", seen)
	}
}

func TestDevHandler(t *testing.T) {
	svc := &fakeService{events: make(chan json.RawMessage, 1)}
	b := NewBridge(svc)
	assets := fstest.MapFS{
		"index.html":    {Data: []byte("<html>app</html>")},
		"assets/app.js": {Data: []byte("js")},
	}
	srv := httptest.NewServer(DevHandler(b, assets))
	defer srv.Close()

	post := func(header bool) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/rpc", strings.NewReader(`{"method":"echo","params":{"x":2}}`))
		if header {
			req.Header.Set("X-WGC", "1")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if resp := post(false); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("call without header: %s", resp.Status)
	}
	resp := post(true)
	body, _ := io.ReadAll(resp.Body)
	if e := decode(t, string(body)); string(e.Result) != `{"x":2}` {
		t.Fatalf("%s", body)
	}
	for path, want := range map[string]string{"/": "app", "/games": "app", "/assets/app.js": "js"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(b), want) {
			t.Fatalf("%s served %q", path, b)
		}
	}
	// Server-sent events start with the service state.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/events", nil)
	er, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer er.Body.Close()
	line, _ := bufio.NewReader(er.Body).ReadString('\n')
	if !strings.HasPrefix(line, "data: ") || !strings.Contains(line, `"service"`) {
		t.Fatalf("first SSE line %q", line)
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.10", "1.2.9", 1}, {"1.0.0", "1.0.0", 0}, {"v1.0", "1.0.0", 0},
		{"1.0.0-beta", "1.0.0", -1}, {"1.0.0", "1.0.0-rc1", 1}, {"0.9", "1.0", -1},
		{"1.0.0-beta.2", "1.0.0-beta.1", 1}, {"1.0.0-beta.10", "1.0.0-beta.2", 1}, {"1.0.0-beta", "1.0.0-beta.1", -1},
		{"1.0.0-rc.1", "1.0.0-beta.9", 1},
	}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compare(%s, %s) = %d", c.a, c.b, got)
		}
	}
}

func TestWatchUpdates(t *testing.T) {
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if asked.Add(1) == 1 {
			http.Error(w, "busy", http.StatusForbidden)
			return
		}
		io.WriteString(w, `[{"tag_name":"windows-v9.9.9","html_url":"u"}]`)
	}))
	defer srv.Close()
	old, d, r, i := ReleasesURL, updateDelay, updateRetry, updateInterval
	ReleasesURL, updateDelay, updateRetry, updateInterval = srv.URL, time.Millisecond, time.Millisecond, 5*time.Millisecond
	defer func() { ReleasesURL, updateDelay, updateRetry, updateInterval = old, d, r, i }()

	b := NewBridge(&fakeService{events: make(chan json.RawMessage)})
	u := RegisterCommon(b, nil)
	if e := decode(t, b.Call("ui.update", "")); string(e.Result) != "null" {
		t.Fatalf("before the first check: %s", e.Result)
	}
	sub, unsub := b.Subscribe()
	defer unsub()
	<-sub // the service state
	ctx, cancel := context.WithCancel(context.Background())
	var found atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		u.Watch(ctx, func(info UpdateInfo) { found.Add(1) })
	}()
	for asked.Load() < 5 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if found.Load() != 1 {
		t.Fatalf("told %d times", found.Load())
	}
	if msg := string(<-sub); !strings.Contains(msg, `"type":"update"`) || !strings.Contains(msg, "9.9.9") {
		t.Fatalf("event %s", msg)
	}
	if e := decode(t, b.Call("ui.update", "")); !strings.Contains(string(e.Result), `"newer":true`) {
		t.Fatalf("known update: %s", e.Result)
	}
}

// Until the first final release there are only test versions.
func TestCheckUpdateOnlyTests(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `[
			{"tag_name":"windows-v1.0.0-beta.2","prerelease":true},
			{"tag_name":"windows-v1.0.0-beta.10","prerelease":true,"html_url":"new"},
			{"tag_name":"windows-v1.0.0-beta.11","prerelease":true,"draft":true}
		]`)
	}))
	defer srv.Close()
	old, oldV := ReleasesURL, app.Version
	defer func() { ReleasesURL, app.Version = old, oldV }()
	ReleasesURL = srv.URL
	for version, newer := range map[string]bool{"1.0.0-beta.3": true, "1.0.0-beta.10": false, "0.9.0": true, "1.0.0": false} {
		app.Version = version
		info, err := CheckUpdate(context.Background(), srv.Client())
		if err != nil || info.Latest != "1.0.0-beta.10" || info.URL != "new" || info.Newer != newer {
			t.Errorf("%s: %+v %v", version, info, err)
		}
	}
}

func TestCheckUpdate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `[
			{"tag_name":"android-v9.0.0","html_url":"a"},
			{"tag_name":"windows-v1.3.0-beta","html_url":"pre","prerelease":true},
			{"tag_name":"windows-v1.2.0","html_url":"u12","body":"notes","assets":[{"name":"Green-Ping-Client-1.2.0-setup.exe","browser_download_url":"dl"}]},
			{"tag_name":"windows-v1.1.0","html_url":"u11"}
		]`)
	}))
	defer srv.Close()
	old, oldV := ReleasesURL, app.Version
	ReleasesURL, app.Version = srv.URL, "1.1.0"
	defer func() { ReleasesURL, app.Version = old, oldV }()
	info, err := CheckUpdate(context.Background(), srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if !info.Newer || info.Latest != "1.2.0" || info.URL != "u12" || info.Asset != "dl" || info.Notes != "notes" {
		t.Fatalf("%+v", info)
	}
	app.Version = "1.2.0"
	info, _ = CheckUpdate(context.Background(), srv.Client())
	if info.Newer {
		t.Fatalf("%+v", info)
	}
	// Whoever runs a test version gets the next one.
	app.Version = "1.2.0-beta.2"
	info, _ = CheckUpdate(context.Background(), srv.Client())
	if !info.Newer || info.Latest != "1.3.0-beta" {
		t.Fatalf("%+v", info)
	}
}

func TestWithExtension(t *testing.T) {
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	if err := os.WriteFile(at("old.zip"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{
		{"a.zip", ".zip", "a.zip"},
		{"a.ZIP", ".zip", "a.ZIP"},
		{"backup-2026.12.23", ".zip", "backup-2026.12.23.zip"},
		{"old.zip", ".zip", "old.zip"}, // the dialog asked
		{"old", ".zip", "old (2).zip"},
		{"plain", "", "plain"},
	} {
		if got := WithExtension(at(c[0]), c[1]); got != at(c[2]) {
			t.Errorf("%s: %s, want %s", c[0], got, c[2])
		}
	}
}
