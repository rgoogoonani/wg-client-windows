package ui

import (
	"cmp"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/app"
)

// UpdateInfo describes the newest published release.
type UpdateInfo struct {
	Current string `json:"current"`
	Latest  string `json:"latest"`
	Newer   bool   `json:"newer"`
	URL     string `json:"url"`
	Notes   string `json:"notes,omitempty"`
	// Asset is the installer download, when the release has one.
	Asset   string    `json:"asset,omitempty"`
	Checked time.Time `json:"checked"`
}

// compareVersions compares dotted versions ("1.2.10" > "1.2.9"); suffixes
// after '-' sort before the plain version.
func compareVersions(a, b string) int {
	split := func(v string) ([]int, string) {
		v, pre, _ := strings.Cut(strings.TrimPrefix(v, "v"), "-")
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
			return cmp.Compare(x, y)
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

// Where releases are found (variables for tests).
var (
	ReleasesURL  = app.ReleasesAPI
	ReleasesPage = app.ReleasesPage
)

// release is a published version for Windows.
type release struct {
	version, url, notes, asset string
	test                       bool
}

// versionName is what follows app.ReleaseTagPrefix in a tag. It becomes part
// of a file name, so nothing else is accepted.
var versionName = regexp.MustCompile(`^\d+(\.\d+){1,3}(-[0-9A-Za-z.]+)?$`)

func tagVersion(tag string) (string, bool) {
	v, ok := strings.CutPrefix(tag, app.ReleaseTagPrefix)
	return v, ok && versionName.MatchString(v)
}

func get(ctx context.Context, client *http.Client, url, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	req.Header.Set("User-Agent", "GreenPingClient/"+app.Version+" (Windows) update-check")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("update server answered %s", resp.Status)
	}
	return resp, nil
}

// listReleases asks GitHub's API.
func listReleases(ctx context.Context, client *http.Client) ([]release, error) {
	resp, err := get(ctx, client, ReleasesURL+"?per_page=100", "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var list []struct {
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
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&list); err != nil {
		return nil, err
	}
	var out []release
	for _, r := range list {
		v, ok := tagVersion(r.Tag)
		if !ok || r.Draft {
			continue
		}
		rel := release{version: v, url: r.URL, notes: r.Body, test: r.Prerelease || strings.Contains(v, "-")}
		for _, a := range r.Assets {
			if strings.HasSuffix(strings.ToLower(a.Name), "setup.exe") {
				rel.asset = a.URL
			}
		}
		out = append(out, rel)
	}
	return out, nil
}

// feedReleases reads the feed of the releases page: only the last few
// versions and no notes, but without the API's limit of 60 questions an
// hour, which everyone behind one VPN server shares.
func feedReleases(ctx context.Context, client *http.Client) ([]release, error) {
	resp, err := get(ctx, client, ReleasesPage+".atom", "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var feed struct {
		Entries []struct {
			Links []struct {
				Href string `xml:"href,attr"`
			} `xml:"link"`
		} `xml:"entry"`
	}
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&feed); err != nil {
		return nil, err
	}
	var out []release
	for _, e := range feed.Entries {
		for _, l := range e.Links {
			tag := path.Base(l.Href)
			if v, ok := tagVersion(tag); ok {
				out = append(out, release{
					version: v, url: l.Href, test: strings.Contains(v, "-"),
					asset: ReleasesPage + "/download/" + tag + "/Green-Ping-Client-" + v + "-setup.exe",
				})
			}
		}
	}
	return out, nil
}

// CheckUpdate looks for a newer Windows release. Test versions are offered
// to those who run one, and to everyone while there is nothing else.
func CheckUpdate(ctx context.Context, client *http.Client) (UpdateInfo, error) {
	info := UpdateInfo{Current: app.Version}
	releases, err := listReleases(ctx, client)
	if err != nil {
		var feedErr error
		if releases, feedErr = feedReleases(ctx, client); feedErr != nil {
			return info, err
		}
	}
	tests := strings.Contains(app.Version, "-")
	var best *release
	for i := range releases {
		r := &releases[i]
		switch {
		case best == nil:
		case !tests && r.test != best.test:
			if r.test {
				continue
			}
		case compareVersions(r.version, best.version) <= 0:
			continue
		}
		best = r
	}
	if best != nil {
		info.Latest, info.URL, info.Notes, info.Asset = best.version, best.url, best.notes, best.asset
		info.Newer = compareVersions(best.version, app.Version) > 0
	}
	info.Checked = time.Now()
	return info, nil
}

// Updates remembers the newest release, looks for one now and then, and
// installs it when the user asks for it.
type Updates struct {
	// Dir keeps the downloaded setup and which version the user heard of.
	Dir string
	// Start runs the downloaded setup, which replaces this program.
	Start func(setup string) error

	b      *Bridge
	client *http.Client // for questions
	files  *http.Client // for the setup: may take long

	mu        sync.Mutex
	latest    *UpdateInfo
	published string // the version the page was told about
	state     UpdateState
	cancel    context.CancelFunc // ends the running installation
}

func (u *Updates) register() {
	u.b.Handle("ui.checkUpdate", func(ctx context.Context, _ json.RawMessage) (any, error) {
		return u.check(ctx)
	})
	u.b.Handle("ui.update", func(ctx context.Context, _ json.RawMessage) (any, error) {
		u.mu.Lock()
		defer u.mu.Unlock()
		return u.latest, nil
	})
	u.b.Handle("ui.updateState", func(ctx context.Context, _ json.RawMessage) (any, error) {
		u.mu.Lock()
		defer u.mu.Unlock()
		return u.state, nil
	})
	u.b.Handle("ui.installUpdate", func(ctx context.Context, _ json.RawMessage) (any, error) {
		return nil, u.install()
	})
	u.b.Handle("ui.cancelUpdate", func(ctx context.Context, _ json.RawMessage) (any, error) {
		u.mu.Lock()
		defer u.mu.Unlock()
		if u.cancel != nil {
			u.cancel()
		}
		return nil, nil
	})
}

func (u *Updates) check(ctx context.Context) (UpdateInfo, error) {
	info, err := CheckUpdate(ctx, u.client)
	if err != nil {
		return info, CodedError("update_check", err.Error())
	}
	u.mu.Lock()
	u.latest = &info
	u.mu.Unlock()
	return info, nil
}

// How often Watch looks for a new version.
var (
	updateDelay    = time.Minute // after the start: the network may still come up
	updateRetry    = 30 * time.Minute
	updateInterval = 12 * time.Hour
)

// Watch looks for new versions while the user wants that and tells the page.
// It calls found once per version, also over restarts of the program.
func (u *Updates) Watch(ctx context.Context, found func(UpdateInfo)) {
	u.removeSetups("")
	wait := updateDelay
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = updateRetry
		if !u.wanted(ctx) {
			continue
		}
		info, err := u.check(ctx)
		if err != nil {
			continue
		}
		wait = updateInterval
		if !info.Newer || info.Latest == u.published {
			continue
		}
		u.published = info.Latest
		u.publish("update", info)
		if found != nil && u.told() != info.Latest {
			u.setTold(info.Latest)
			found(info)
		}
	}
}

// wanted reports whether to look for a new version now: the user wants it
// and is not playing with "pause background work".
func (u *Updates) wanted(ctx context.Context) bool {
	var s struct {
		CheckUpdates bool   `json:"checkUpdates"`
		Mode         string `json:"mode"`
		Gaming       struct {
			PauseBackground bool `json:"pauseBackground"`
		} `json:"gaming"`
	}
	raw, err := u.b.call(ctx, "settings.get", nil)
	if err != nil || json.Unmarshal(raw, &s) != nil || !s.CheckUpdates {
		return false
	}
	if s.Mode != "gaming" || !s.Gaming.PauseBackground {
		return true
	}
	var st struct {
		State string `json:"state"`
	}
	raw, err = u.b.call(ctx, "status.get", nil)
	return err == nil && json.Unmarshal(raw, &st) == nil && st.State != "connected"
}

func (u *Updates) told() string {
	if u.Dir == "" {
		return ""
	}
	b, _ := os.ReadFile(filepath.Join(u.Dir, "told.txt"))
	return strings.TrimSpace(string(b))
}

func (u *Updates) setTold(version string) {
	if u.Dir == "" || os.MkdirAll(u.Dir, 0o700) != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(u.Dir, "told.txt"), []byte(version), 0o600)
}

func (u *Updates) publish(typ string, data any) {
	msg, _ := json.Marshal(map[string]any{"type": typ, "data": data})
	u.b.Publish(msg)
}
