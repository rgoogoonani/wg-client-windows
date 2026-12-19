package gameping

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Text is a name in English and Persian.
type Text struct {
	En string `json:"en"`
	Fa string `json:"fa,omitempty"`
}

// Target is one server address to probe.
type Target struct {
	Host     string `json:"host"`
	TCPPorts []int  `json:"tcpPorts,omitempty"`
	ICMP     bool   `json:"icmp"`
	// UDPEcho is the port of a UDP echo beacon (for example Amazon
	// GameLift ping beacons on 7770) that answers any datagram.
	UDPEcho int    `json:"udpEcho,omitempty"`
	Note    string `json:"note,omitempty"`
}

// Region groups the servers of one game location.
type Region struct {
	ID      string   `json:"id"`
	Name    Text     `json:"name"`
	Targets []Target `json:"targets"`
}

// Dynamic describes a server list fetched at run time.
type Dynamic struct {
	Type  string `json:"type"` // "valve-sdr"
	AppID int    `json:"appid,omitempty"`
}

// Processes lists the executables / packages of a game per platform, used
// by gaming mode to route only the game through the VPN.
type Processes struct {
	Windows []string `json:"windows,omitempty"`
	Android []string `json:"android,omitempty"`
}

// Game is one title.
type Game struct {
	ID        string     `json:"id"`
	Name      Text       `json:"name"`
	Platforms []string   `json:"platforms"`
	Icon      string     `json:"icon,omitempty"`
	Regions   []Region   `json:"regions"`
	Dynamic   *Dynamic   `json:"dynamic,omitempty"`
	Processes *Processes `json:"processes,omitempty"`
}

// List is the game-servers.json document shared with the Android app.
type List struct {
	Version int    `json:"version"`
	Updated string `json:"updated"`
	Games   []Game `json:"games"`
}

// SupportedVersion is the schema version this build understands.
const SupportedVersion = 1

//go:embed game-servers.json
var bundled []byte

// Bundled returns the list shipped with the app.
func Bundled() List {
	l, err := Parse(bundled)
	if err != nil {
		panic("bundled game-servers.json is invalid: " + err.Error())
	}
	return l
}

// Parse decodes and cleans a list. Invalid entries are dropped so a newer
// list with small mistakes still works; a list without usable games fails.
func Parse(b []byte) (List, error) {
	var l List
	if err := json.Unmarshal(b, &l); err != nil {
		return List{}, fmt.Errorf("invalid game list: %w", err)
	}
	if l.Version != SupportedVersion {
		return List{}, fmt.Errorf("unsupported game list version %d", l.Version)
	}
	if _, err := time.Parse("2006-01-02", l.Updated); err != nil {
		return List{}, fmt.Errorf("invalid game list date %q", l.Updated)
	}
	seen := map[string]bool{}
	games := l.Games[:0]
	for _, g := range l.Games {
		g.ID = strings.TrimSpace(g.ID)
		if g.ID == "" || seen[g.ID] || g.Name.En == "" {
			continue
		}
		var regions []Region
		rseen := map[string]bool{}
		for _, r := range g.Regions {
			if r.ID == "" || rseen[r.ID] {
				continue
			}
			var ts []Target
			for _, t := range r.Targets {
				t.Host = strings.TrimSpace(t.Host)
				if t.Host == "" || strings.ContainsAny(t.Host, " /") {
					continue
				}
				ports := t.TCPPorts[:0]
				for _, p := range t.TCPPorts {
					if p > 0 && p < 65536 {
						ports = append(ports, p)
					}
				}
				t.TCPPorts = ports
				if t.UDPEcho < 0 || t.UDPEcho > 65535 {
					t.UDPEcho = 0
				}
				if !t.ICMP && len(t.TCPPorts) == 0 && t.UDPEcho == 0 {
					continue
				}
				ts = append(ts, t)
			}
			if len(ts) == 0 {
				continue
			}
			r.Targets = ts
			if r.Name.En == "" {
				r.Name.En = r.ID
			}
			rseen[r.ID] = true
			regions = append(regions, r)
		}
		g.Regions = regions
		if g.Dynamic != nil && g.Dynamic.Type != "valve-sdr" {
			g.Dynamic = nil
		}
		if len(g.Regions) == 0 && g.Dynamic == nil {
			continue
		}
		seen[g.ID] = true
		games = append(games, g)
	}
	l.Games = games
	if len(l.Games) == 0 {
		return List{}, errors.New("the game list is empty")
	}
	return l, nil
}

// ForPlatform returns the games available on a platform.
func (l List) ForPlatform(platform string) []Game {
	var out []Game
	for _, g := range l.Games {
		for _, p := range g.Platforms {
			if p == platform {
				out = append(out, g)
				break
			}
		}
	}
	return out
}

// Game finds a game by id.
func (l List) Game(id string) (Game, bool) {
	for _, g := range l.Games {
		if g.ID == id {
			return g, true
		}
	}
	return Game{}, false
}

// DefaultURL is where the shared list is published (the default branch of
// the public repository).
var DefaultURL = "https://raw.githubusercontent.com/rgoogoonani/wg-client/HEAD/game-servers.json"

// SDRURL is the Steam Datagram Relay configuration endpoint.
var SDRURL = "https://api.steampowered.com/ISteamApps/GetSDRConfig/v1/?appid=%d"

// Catalog keeps the newest known list and expands dynamic games.
type Catalog struct {
	Platform string
	URL      string
	Client   *http.Client

	dir string

	mu     sync.Mutex
	list   List
	source string
	sdr    map[int]sdrCache
}

type sdrCache struct {
	regions []Region
	fetched time.Time
}

// NewCatalog loads the cached list from dir if it is newer than the
// bundled one.
func NewCatalog(dir, platform string, client *http.Client) *Catalog {
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	c := &Catalog{Platform: platform, URL: DefaultURL, Client: client, dir: dir, list: Bundled(), source: "bundled", sdr: map[int]sdrCache{}}
	if b, err := os.ReadFile(c.cachePath()); err == nil {
		if l, err := Parse(b); err == nil && l.Updated >= c.list.Updated {
			c.list, c.source = l, "downloaded"
		}
	}
	return c
}

func (c *Catalog) cachePath() string { return filepath.Join(c.dir, "game-servers.json") }

// Info describes the list in use.
type Info struct {
	Updated string `json:"updated"`
	Source  string `json:"source"`
	Games   []Game `json:"games"`
}

// Info returns the games of the catalog platform.
func (c *Catalog) Info() Info {
	c.mu.Lock()
	defer c.mu.Unlock()
	games := c.list.ForPlatform(c.Platform)
	if games == nil {
		games = []Game{}
	}
	return Info{Updated: c.list.Updated, Source: c.source, Games: games}
}

// Refresh downloads the shared list and keeps it if it is at least as new
// as the one in use. It reports whether the list changed.
func (c *Catalog) Refresh(ctx context.Context) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL, nil)
	if err != nil {
		return false, err
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("game list download: %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return false, err
	}
	l, err := Parse(b)
	if err != nil {
		return false, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if l.Updated < c.list.Updated {
		return false, nil
	}
	changed := l.Updated != c.list.Updated || c.source != "downloaded"
	c.list, c.source = l, "downloaded"
	if c.dir != "" {
		if err := os.MkdirAll(c.dir, 0o755); err == nil {
			tmp := c.cachePath() + ".tmp"
			if err := os.WriteFile(tmp, b, 0o644); err == nil {
				_ = os.Rename(tmp, c.cachePath())
			}
		}
	}
	return changed, nil
}

// Game returns a game with dynamic regions expanded (falling back to the
// static regions when the dynamic source is unreachable).
func (c *Catalog) Game(ctx context.Context, id string) (Game, error) {
	c.mu.Lock()
	g, ok := c.list.Game(id)
	c.mu.Unlock()
	if !ok {
		return Game{}, fmt.Errorf("unknown game %q", id)
	}
	if g.Dynamic == nil || g.Dynamic.Type != "valve-sdr" || g.Dynamic.AppID <= 0 {
		return g, nil
	}
	regions, err := c.sdrRegions(ctx, g.Dynamic.AppID)
	if err != nil || len(regions) == 0 {
		if len(g.Regions) == 0 {
			if err == nil {
				err = errors.New("no servers listed")
			}
			return Game{}, fmt.Errorf("cannot load the server list of %s: %w", g.Name.En, err)
		}
		return g, nil
	}
	g.Regions = regions
	return g, nil
}

func (c *Catalog) sdrRegions(ctx context.Context, appid int) ([]Region, error) {
	c.mu.Lock()
	if e, ok := c.sdr[appid]; ok && time.Since(e.fetched) < 6*time.Hour {
		c.mu.Unlock()
		return e.regions, nil
	}
	c.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf(SDRURL, appid), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("steam: %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	regions, err := ParseSDR(b)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.sdr[appid] = sdrCache{regions: regions, fetched: time.Now()}
	c.mu.Unlock()
	return regions, nil
}

type sdrConfig struct {
	Pops map[string]struct {
		Desc   string `json:"desc"`
		Relays []struct {
			IPv4 string `json:"ipv4"`
		} `json:"relays"`
	} `json:"pops"`
}

// sdrPersian names Valve relay locations in Persian.
var sdrPersian = map[string]string{
	"ams": "آمستردام", "atl": "آتلانتا", "bom": "بمبئی", "can": "گوانگژو", "ctu": "چنگدو",
	"dfw": "دالاس", "dxb": "دبی", "eat": "واشنگتن", "fra": "فرانکفورت", "gru": "سائوپائولو",
	"hel": "هلسینکی", "hkg": "هنگ‌کنگ", "iad": "ویرجینیا", "jnb": "ژوهانسبورگ", "lax": "لس‌آنجلس",
	"lhr": "لندن", "lim": "لیما", "lux": "لوکزامبورگ", "maa": "چنای", "mad": "مادرید",
	"ord": "شیکاگو", "par": "پاریس", "pwg": "پکن", "scl": "سانتیاگو", "sea": "سیاتل",
	"sgp": "سنگاپور", "sha": "شانگهای", "sto": "استکهلم", "syd": "سیدنی", "tyo": "توکیو",
	"vie": "وین", "waw": "ورشو", "seo": "سئول", "eze": "بوئنوس‌آیرس", "bog": "بوگوتا",
}

// sdrOrder puts locations closest to Iran first.
var sdrOrder = []string{"dxb", "vie", "fra", "waw", "sto", "hel", "ams", "par", "lux", "lhr", "mad", "bom", "maa"}

// ParseSDR converts a Steam Datagram Relay config into regions (two relays
// per location are kept; relays answer ICMP).
func ParseSDR(b []byte) ([]Region, error) {
	var cfg sdrConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, err
	}
	rank := map[string]int{}
	for i, id := range sdrOrder {
		rank[id] = i + 1
	}
	var out []Region
	for id, pop := range cfg.Pops {
		var ts []Target
		for _, r := range pop.Relays {
			if r.IPv4 == "" {
				continue
			}
			ts = append(ts, Target{Host: r.IPv4, ICMP: true, Note: "steam relay"})
			if len(ts) == 2 {
				break
			}
		}
		if len(ts) == 0 {
			continue
		}
		base := id
		if len(base) > 3 {
			base = base[:3]
		}
		name := Text{En: pop.Desc, Fa: sdrPersian[base]}
		if name.En == "" {
			name.En = strings.ToUpper(id)
		}
		if name.Fa == "" {
			name.Fa = name.En
		}
		out = append(out, Region{ID: id, Name: name, Targets: ts})
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := rank[out[i].ID], rank[out[j].ID]
		if ri == 0 {
			ri = 1000
		}
		if rj == 0 {
			rj = 1000
		}
		if ri != rj {
			return ri < rj
		}
		return out[i].Name.En < out[j].Name.En
	})
	if len(out) == 0 {
		return nil, errors.New("no relays in the Steam config")
	}
	return out, nil
}
