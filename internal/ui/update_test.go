package ui

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/app"
)

// useReleases takes srv for GitHub (API at /, releases page at /page) and
// version for this program's, until the test ends.
func useReleases(t *testing.T, srv *httptest.Server, version string) {
	api, page, v := ReleasesURL, ReleasesPage, app.Version
	ReleasesURL, ReleasesPage, app.Version = srv.URL, srv.URL+"/page", version
	t.Cleanup(func() { ReleasesURL, ReleasesPage, app.Version = api, page, v })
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
	d, r, i := updateDelay, updateRetry, updateInterval
	updateDelay, updateRetry, updateInterval = time.Millisecond, time.Millisecond, 5*time.Millisecond
	defer func() { updateDelay, updateRetry, updateInterval = d, r, i }()
	useReleases(t, srv, "1.0.0")

	b := NewBridge(&fakeService{events: make(chan json.RawMessage)})
	u := RegisterCommon(b, nil)
	u.Dir = t.TempDir()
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

	// The next start of the program does not tell about it again.
	u2 := RegisterCommon(b, nil)
	u2.Dir = u.Dir
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() {
		defer close(done)
		u2.Watch(ctx, func(info UpdateInfo) { found.Add(1) })
	}()
	for n := asked.Load() + 3; asked.Load() < n; {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if found.Load() != 1 {
		t.Fatalf("told again after a restart")
	}
	if e := decode(t, b.Call("ui.update", "")); !strings.Contains(string(e.Result), `"newer":true`) {
		t.Fatalf("the page is not told after a restart: %s", e.Result)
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
	useReleases(t, srv, "")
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
	useReleases(t, srv, "1.1.0")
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

// The feed answers when the API does not.
func TestCheckUpdateFeed(t *testing.T) {
	feed := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/page.atom" {
			http.Error(w, "rate limit exceeded", http.StatusForbidden)
			return
		}
		w.WriteHeader(feed)
		io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:media="http://search.yahoo.com/mrss/" xml:lang="en-US">
  <link type="text/html" rel="alternate" href="https://github.com/o/r/releases"/>
  <entry><id>1</id><link rel="alternate" type="text/html" href="https://github.com/o/r/releases/tag/android-v3.0.0"/><title>a</title></entry>
  <entry><id>2</id><link rel="alternate" type="text/html" href="https://github.com/o/r/releases/tag/windows-v1.0.0-beta.9"/><title>b</title></entry>
  <entry><id>3</id><link rel="alternate" type="text/html" href="https://github.com/o/r/releases/tag/windows-v1.0.0-beta.10"/><title>c</title></entry>
  <entry><id>4</id><link rel="alternate" type="text/html" href="https://github.com/o/r/releases/tag/windows-v2..%5Cx"/><title>d</title></entry>
</feed>`)
	}))
	defer srv.Close()
	useReleases(t, srv, "1.0.0-beta.4")
	info, err := CheckUpdate(context.Background(), srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if !info.Newer || info.Latest != "1.0.0-beta.10" || info.URL != "https://github.com/o/r/releases/tag/windows-v1.0.0-beta.10" ||
		info.Asset != srv.URL+"/page/download/windows-v1.0.0-beta.10/Green-Ping-Client-1.0.0-beta.10-setup.exe" {
		t.Fatalf("%+v", info)
	}
	feed = http.StatusBadGateway
	if _, err := CheckUpdate(context.Background(), srv.Client()); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("both down: %v", err)
	}
}

// TestCheckUpdateOnline asks the real GitHub (WGC_ONLINE=1, in CI).
func TestCheckUpdateOnline(t *testing.T) {
	if os.Getenv("WGC_ONLINE") != "1" {
		t.Skip("needs WGC_ONLINE=1")
	}
	old := app.Version
	defer func() { app.Version = old }()
	app.Version = "1.0.0-beta.1"
	u := RegisterCommon(NewBridge(&fakeService{events: make(chan json.RawMessage)}), nil)
	for name, list := range map[string]func(context.Context, *http.Client) ([]release, error){"api": listReleases, "feed": feedReleases} {
		t.Run(name, func(t *testing.T) {
			releases, err := list(context.Background(), http.DefaultClient)
			if err != nil && name == "api" {
				t.Skipf("the API does not answer this address: %v", err)
			}
			if err != nil || len(releases) == 0 {
				t.Fatalf("%+v %v", releases, err)
			}
			for _, r := range releases[:1] {
				if compareVersions(r.version, app.Version) <= 0 {
					t.Errorf("newest version %s", r.version)
				}
				name := r.asset[strings.LastIndexByte(r.asset, '/')+1:]
				if _, err := u.publishedHash(context.Background(), strings.TrimSuffix(r.asset, name)+"SHA256SUMS.txt", name); err != nil {
					t.Errorf("%s: %v", r.asset, err)
				}
			}
		})
	}
}

func TestPausedWhilePlaying(t *testing.T) {
	svc := &fakeService{events: make(chan json.RawMessage), answers: map[string]string{}}
	u := RegisterCommon(NewBridge(svc), nil)
	for _, c := range []struct {
		settings, status string
		want             bool
	}{
		{`{"checkUpdates":true,"mode":"everyday"}`, `{"state":"connected"}`, true},
		{`{"checkUpdates":false,"mode":"everyday"}`, `{"state":"connected"}`, false},
		{`{"checkUpdates":true,"mode":"gaming","gaming":{"pauseBackground":true}}`, `{"state":"connected"}`, false},
		{`{"checkUpdates":true,"mode":"gaming","gaming":{"pauseBackground":true}}`, `{"state":"disconnected"}`, true},
		{`{"checkUpdates":true,"mode":"gaming","gaming":{"pauseBackground":false}}`, `{"state":"connected"}`, true},
	} {
		svc.answers["settings.get"], svc.answers["status.get"] = c.settings, c.status
		if got := u.wanted(context.Background()); got != c.want {
			t.Errorf("%s %s: %v", c.settings, c.status, got)
		}
	}
}

// setupServer publishes one release whose setup can be cut off or damaged.
type setupServer struct {
	*httptest.Server
	setup []byte
	mu    sync.Mutex
	cuts  int    // so many downloads end after a third of what is left
	hang  bool   // downloads stop without ending
	sums  string // instead of the right SHA256SUMS.txt
	asked []string
}

func newSetupServer(t *testing.T) *setupServer {
	s := &setupServer{setup: make([]byte, 300<<10)}
	for i := range s.setup {
		s.setup[i] = byte(i * i >> 8)
	}
	const file = "/page/download/windows-v1.1.0/Green-Ping-Client-1.1.0-setup.exe"
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.URL.Path {
		case "/":
			fmt.Fprintf(w, `[{"tag_name":"windows-v1.1.0","assets":[{"name":"Green-Ping-Client-1.1.0-setup.exe","browser_download_url":"%s"}]}]`, s.URL+file)
		case path.Dir(file) + "/SHA256SUMS.txt":
			if s.sums != "" {
				io.WriteString(w, s.sums)
				return
			}
			fmt.Fprintf(w, "%x  openvpn.tar.gz\n%x  Green-Ping-Client-1.1.0-setup.exe\n", sha256.Sum256(nil), sha256.Sum256(s.setup))
		case file:
			s.asked = append(s.asked, r.Header.Get("Range"))
			from := 0
			if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-", &from); err == nil {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, len(s.setup)-1, len(s.setup)))
				w.Header().Set("Content-Length", fmt.Sprint(len(s.setup)-from))
				w.WriteHeader(http.StatusPartialContent)
			} else {
				w.Header().Set("Content-Length", fmt.Sprint(len(s.setup)))
			}
			rest := s.setup[from:]
			if s.hang {
				w.Write(rest[:len(rest)/3])
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				return
			}
			if s.cuts > 0 {
				s.cuts--
				w.Write(rest[:len(rest)/3])
				w.(http.Flusher).Flush()
				panic(http.ErrAbortHandler)
			}
			w.Write(rest)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	useReleases(t, s.Server, "1.0.0")
	tries, pause, stall, wait := downloadTries, downloadPause, downloadStall, setupTime
	downloadPause, setupTime = time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { downloadTries, downloadPause, downloadStall, setupTime = tries, pause, stall, wait })
	return s
}

func TestInstallUpdate(t *testing.T) {
	type result struct {
		state   UpdateState // the last one
		phases  []string
		started string
		calls   []string
	}
	dir := t.TempDir()
	install := func(t *testing.T, start func(string) error, during func(b *Bridge, s UpdateState)) (res result) {
		svc := &fakeService{events: make(chan json.RawMessage), answers: map[string]string{"app.prepareUpdate": "null"}}
		b := NewBridge(svc)
		u := RegisterCommon(b, nil)
		u.Dir = dir
		u.Start = func(setup string) error {
			res.started = setup
			if start != nil {
				return start(setup)
			}
			return nil
		}
		if e := decode(t, b.Call("ui.installUpdate", "")); e.Error == nil || e.Error.Code != "not_found" {
			t.Fatalf("installs an unknown version: %+v", e)
		}
		if e := decode(t, b.Call("ui.checkUpdate", "")); e.Error != nil {
			t.Fatal(e.Error)
		}
		sub, unsub := b.Subscribe()
		defer unsub()
		if e := decode(t, b.Call("ui.installUpdate", "")); e.Error != nil {
			t.Fatal(e.Error)
		}
		timeout := time.After(20 * time.Second)
		for {
			select {
			case msg := <-sub:
				var ev struct {
					Type string
					Data UpdateState
				}
				if json.Unmarshal(msg, &ev); ev.Type != "updateState" {
					continue
				}
				res.state = ev.Data
				if n := len(res.phases); n == 0 || res.phases[n-1] != ev.Data.Phase {
					res.phases = append(res.phases, ev.Data.Phase)
				}
				if during != nil {
					during(b, ev.Data)
				}
				if ev.Data.Phase == "" || ev.Data.Phase == "failed" {
					svc.mu.Lock()
					defer svc.mu.Unlock()
					res.calls = svc.calls
					return res
				}
			case <-timeout:
				t.Fatalf("no end: %+v", res)
			}
		}
	}

	t.Run("over a bad line", func(t *testing.T) {
		s := newSetupServer(t)
		s.cuts = downloadTries + 2 // more than fail in a row
		res := install(t, nil, nil)
		got, err := os.ReadFile(res.started)
		if err != nil || string(got) != string(s.setup) || filepath.Base(res.started) != "Green-Ping-Client-1.1.0-setup.exe" {
			t.Fatalf("setup %s: %d bytes, %v", res.started, len(got), err)
		}
		if !slices.Equal(res.phases, []string{"downloading", "starting", ""}) || !slices.Contains(res.calls, "app.prepareUpdate{}") {
			t.Fatalf("%+v", res)
		}
		if len(s.asked) != downloadTries+3 || s.asked[0] != "" || s.asked[1] != "bytes=102400-" {
			t.Fatalf("asked for %q", s.asked)
		}
	})
	t.Run("again without a download, permission refused", func(t *testing.T) {
		s := newSetupServer(t)
		res := install(t, func(string) error { return CodedError("cancelled", "no") }, nil)
		if len(s.asked) != 0 || res.state != (UpdateState{}) || !slices.Contains(res.calls, `app.prepareUpdate{"cancel":true}`) {
			t.Fatalf("%q %+v", s.asked, res)
		}
	})
	t.Run("damaged", func(t *testing.T) {
		s := newSetupServer(t)
		s.sums = strings.Repeat("ab", 32) + "  Green-Ping-Client-1.1.0-setup.exe\n"
		if res := install(t, nil, nil); res.state.Error != "update_damaged" || res.started != "" {
			t.Fatalf("%+v", res)
		}
		s.sums = strings.Repeat("ab", 32) + "  other.exe\n"
		if res := install(t, nil, nil); res.state.Error != "update_damaged" || res.started != "" {
			t.Fatalf("without a hash: %+v", res)
		}
		if left, _ := filepath.Glob(filepath.Join(dir, "setup", "*")); len(left) > 1 {
			t.Fatalf("left behind: %q", left)
		}
	})
	t.Run("server gone", func(t *testing.T) {
		s := newSetupServer(t)
		s.setup = s.setup[:3000]
		s.setup[7] ^= 1
		downloadStall, downloadTries, s.hang = 30*time.Millisecond, 2, true
		s.setup = s.setup[:2] // nothing gets through: a third of two bytes
		if res := install(t, nil, nil); res.state.Error != "update_failed" || res.started != "" {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		s := newSetupServer(t)
		s.setup[7] ^= 1
		s.hang = true
		res := install(t, nil, func(b *Bridge, st UpdateState) {
			if st.Done > 0 {
				b.Call("ui.cancelUpdate", "")
			}
		})
		if res.state != (UpdateState{}) || res.started != "" {
			t.Fatalf("%+v", res)
		}
	})
}
