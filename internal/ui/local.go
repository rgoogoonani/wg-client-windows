package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/app"
)

// AppInfo is a program the user can pick for per-app routing.
type AppInfo struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Icon    string `json:"icon,omitempty"` // data: URL (PNG)
	Running bool   `json:"running"`
	// Source is "running", "start" (Start menu) or "steam".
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
	case ap < bp:
		return -1
	}
	return 1
}

// ReleasesURL is queried by CheckUpdate (a variable for tests).
var ReleasesURL = app.ReleasesAPI

// CheckUpdate looks for a newer Windows release.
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
	for _, r := range releases {
		if r.Draft || r.Prerelease || !strings.HasPrefix(r.Tag, app.ReleaseTagPrefix) {
			continue
		}
		v := strings.TrimPrefix(r.Tag, app.ReleaseTagPrefix)
		if info.Latest != "" && compareVersions(v, info.Latest) <= 0 {
			continue
		}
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

// RegisterCommon adds the platform independent ui.* methods.
func RegisterCommon(b *Bridge, extras func() map[string]any) {
	client := &http.Client{Timeout: 20 * time.Second}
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
		return CheckUpdate(ctx, client)
	})
}
