package ui

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/app"
)

// AppInfo is a program the user can pick for per-app routing.
type AppInfo struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Kind    string `json:"kind,omitempty"` // "folder" for games; else a program
	Icon    string `json:"icon,omitempty"` // data: URL (PNG)
	Running bool   `json:"running"`
	// Source is "running", "start" (Start menu), "steam", "epic" or "riot".
	Source string `json:"source"`
}

// UpdateInfo describes the newest published release.
type UpdateInfo struct {
	Current string `json:"current"`
	Latest  string `json:"latest"`
	Newer   bool   `json:"newer"`
	URL     string `json:"url"`
	Notes   string `json:"notes,omitempty"`
	// Asset is the installer download, when the release has one.
	Asset string `json:"asset,omitempty"`
}

// WithExtension completes a file name chosen in the save dialog: Windows
// hides known extensions there and leaves them out of the result. A file
// that exists is not replaced then, as the dialog asked about another name.
func WithExtension(path, ext string) string {
	if ext == "" || strings.EqualFold(filepath.Ext(path), ext) {
		return path
	}
	out := path + ext
	for i := 2; ; i++ {
		if _, err := os.Stat(out); err != nil {
			return out
		}
		out = fmt.Sprintf("%s (%d)%s", path, i, ext)
	}
}

// Version compares dotted versions ("1.2.10" > "1.2.9"); suffixes after
// '-' sort before the plain version.
func compareVersions(a, b string) int {
	split := func(v string) ([]int, string) {
		v = strings.TrimPrefix(v, "v")
		pre := ""
		if i := strings.IndexByte(v, '-'); i >= 0 {
			v, pre = v[:i], v[i+1:]
		}
		var nums []int
		for _, p := range strings.Split(v, ".") {
			n, _ := strconv.Atoi(p)
			nums = append(nums, n)
		}
		return nums, pre
	}
	an, ap := split(a)
	bn, bp := split(b)
	for i := 0; i < len(an) || i < len(bn); i++ {
		var x, y int
		if i < len(an) {
			x = an[i]
		}
		if i < len(bn) {
			y = bn[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case ap == bp:
		return 0
	case ap == "":
		return 1
	case bp == "":
		return -1
	}
	return comparePrerelease(ap, bp)
}

// comparePrerelease compares "beta.10" and "beta.2" part by part, numbers
// as numbers.
func comparePrerelease(a, b string) int {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(x) && i < len(y); i++ {
		m, errM := strconv.Atoi(x[i])
		n, errN := strconv.Atoi(y[i])
		c := strings.Compare(x[i], y[i])
		if errM == nil && errN == nil {
			c = cmp.Compare(m, n)
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(x), len(y))
}

// ReleasesURL is queried by CheckUpdate (a variable for tests).
var ReleasesURL = app.ReleasesAPI

// CheckUpdate looks for a newer Windows release. Test versions are offered
// to those who run one, and to everyone while there is nothing else.
func CheckUpdate(ctx context.Context, client *http.Client) (UpdateInfo, error) {
	info := UpdateInfo{Current: app.Version}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ReleasesURL+"?per_page=30", nil)
	if err != nil {
		return info, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "GreenPingClient/"+app.Version+" (Windows) update-check")
	resp, err := client.Do(req)
	if err != nil {
		return info, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return info, fmt.Errorf("update server answered %s", resp.Status)
	}
	var releases []struct {
		Tag        string `json:"tag_name"`
		URL        string `json:"html_url"`
		Body       string `json:"body"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
		Assets     []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&releases); err != nil {
		return info, err
	}
	tests := strings.Contains(app.Version, "-")
	final := false // info holds a final version
	for _, r := range releases {
		if r.Draft || !strings.HasPrefix(r.Tag, app.ReleaseTagPrefix) {
			continue
		}
		v := strings.TrimPrefix(r.Tag, app.ReleaseTagPrefix)
		test := r.Prerelease || strings.Contains(v, "-")
		if !tests && test && final {
			continue
		}
		if info.Latest != "" && (tests || test || final) && compareVersions(v, info.Latest) <= 0 {
			continue
		}
		final = !test
		info.Latest, info.URL, info.Notes, info.Asset = v, r.URL, r.Body, ""
		for _, a := range r.Assets {
			if strings.HasSuffix(strings.ToLower(a.Name), "setup.exe") {
				info.Asset = a.URL
			}
		}
	}
	info.Newer = info.Latest != "" && compareVersions(info.Latest, app.Version) > 0
	return info, nil
}

// Updates remembers the newest release and looks for one now and then.
type Updates struct {
	b       *Bridge
	client  *http.Client
	mu      sync.Mutex
	latest  *UpdateInfo
	offered string // the version Watch told about
}

func (u *Updates) check(ctx context.Context) (UpdateInfo, error) {
	info, err := CheckUpdate(ctx, u.client)
	if err == nil {
		u.mu.Lock()
		u.latest = &info
		u.mu.Unlock()
	}
	return info, err
}

// How often Watch looks for a new version.
var (
	updateDelay    = time.Minute // after the start: the network may still come up
	updateRetry    = 30 * time.Minute
	updateInterval = 12 * time.Hour
)

// Watch looks for new versions while the user wants that, tells the page
// and calls found, once per version.
func (u *Updates) Watch(ctx context.Context, found func(UpdateInfo)) {
	wait := updateDelay
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = updateRetry
		var s struct {
			CheckUpdates bool `json:"checkUpdates"`
		}
		raw, err := u.b.call(ctx, "settings.get", nil)
		if err != nil || json.Unmarshal(raw, &s) != nil || !s.CheckUpdates {
			continue
		}
		info, err := u.check(ctx)
		if err != nil {
			continue
		}
		wait = updateInterval
		if !info.Newer || info.Latest == u.offered {
			continue
		}
		u.offered = info.Latest
		msg, _ := json.Marshal(map[string]any{"type": "update", "data": info})
		u.b.Publish(msg)
		if found != nil {
			found(info)
		}
	}
}

// RegisterCommon adds the platform independent ui.* methods.
func RegisterCommon(b *Bridge, extras func() map[string]any) *Updates {
	u := &Updates{b: b, client: &http.Client{Timeout: 20 * time.Second}}
	b.Handle("ui.info", func(ctx context.Context, _ json.RawMessage) (any, error) {
		info := map[string]any{"name": app.Name, "version": app.Version, "serviceUp": b.ServiceUp()}
		if extras != nil {
			for k, v := range extras() {
				info[k] = v
			}
		}
		return info, nil
	})
	b.Handle("ui.hello", func(ctx context.Context, _ json.RawMessage) (any, error) {
		// A (re)loaded page asks for the current service state.
		b.Publish(serviceEvent(b.ServiceUp()))
		return nil, nil
	})
	b.Handle("ui.checkUpdate", func(ctx context.Context, _ json.RawMessage) (any, error) {
		return u.check(ctx)
	})
	b.Handle("ui.update", func(ctx context.Context, _ json.RawMessage) (any, error) {
		u.mu.Lock()
		defer u.mu.Unlock()
		return u.latest, nil
	})
	return u
}
