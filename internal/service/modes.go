package service

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// Presets are groups of Windows programs for split tunnelling (names shared
// with the Android app: games, discord, browsers, telegram, social).
var Presets = map[string][]string{
	"discord":  {"Discord.exe", "DiscordPTB.exe", "DiscordCanary.exe"},
	"browsers": {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "browser.exe"},
	"telegram": {"Telegram.exe", "Unigram.exe", "AyuGram.exe", "64Gram.exe"},
	"social":   {"WhatsApp.exe", "WhatsApp.Root.exe", "Spotify.exe", "Instagram.exe"},
	// Game launchers; the games preset adds every game from the shared list.
	"games": {"steam.exe", "EpicGamesLauncher.exe", "Battle.net.exe", "EADesktop.exe", "RiotClientServices.exe", "upc.exe", "GalaxyClient.exe"},
}

// presetApps expands a preset into split tunnel rules.
func (c *Core) presetApps(preset string) []store.AppRule {
	names := append([]string(nil), Presets[preset]...)
	if preset == "games" {
		for _, g := range c.games.catalog.Info().Games {
			if g.Processes != nil {
				names = append(names, g.Processes.Windows...)
			}
		}
	}
	return rulesFor(preset, names)
}

// gamingApps keeps the user's game programs: whole paths of programs or
// folders, or file names, without duplicates.
func gamingApps(in []store.AppRule) []store.AppRule {
	seen := map[string]bool{}
	var out []store.AppRule
	for _, r := range in {
		v := strings.TrimSpace(r.Value)
		k := r.Kind + ":" + strings.ToLower(v)
		if v == "" || seen[k] || (r.Kind != "exe" && r.Kind != "folder" && r.Kind != "name") {
			continue
		}
		seen[k] = true
		out = append(out, store.AppRule{Kind: r.Kind, Value: v, Label: r.Label})
	}
	return out
}

func rulesFor(preset string, names []string) []store.AppRule {
	seen := map[string]bool{}
	var out []store.AppRule
	for _, n := range names {
		k := strings.ToLower(n)
		if n == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, store.AppRule{Kind: "name", Value: n, Preset: preset})
	}
	return out
}

// ModeParams are the parameters of mode.apply.
type ModeParams struct {
	Mode   string        `json:"mode"`
	Gaming *store.Gaming `json:"gaming"`
}

// applyMode rewrites the settings for a usage mode.
func (c *Core) applyMode(ctx context.Context, p ModeParams) (store.Settings, error) {
	s := c.Settings.Get()
	switch p.Mode {
	case store.ModeEveryday:
		s.Mode = store.ModeEveryday
		s.Split = store.SplitTunnel{Mode: store.SplitOff, Apps: s.Split.Apps, BypassIranDomains: true, BypassIranIPs: true}
		// The kill switch stays a separate choice: with failover a dead
		// config is replaced quickly, and beginners read a blocked
		// connection as "the internet is broken".
		s.AutoConnect = true
		s.AutoReconnect = true
		s.Failover = true
	case store.ModeGaming:
		if p.Gaming != nil {
			s.Gaming = *p.Gaming
		}
		picked := gamingApps(s.Gaming.Apps)
		s.Gaming.Apps = picked
		if s.Gaming.GameID == "" && len(picked) == 0 {
			return s, rpcErr("bad_request", "choose a game first")
		}
		var names []string
		var gameID string
		if s.Gaming.GameID != "" {
			g, err := c.games.catalog.Game(ctx, s.Gaming.GameID)
			if err != nil {
				return s, rpcErr("not_found", "%v", err)
			}
			gameID = g.ID
			if g.Processes != nil {
				names = g.Processes.Windows
			}
		}
		game := append(append([]store.AppRule(nil), picked...), rulesFor("game:"+gameID, names)...)
		apps := game
		if s.Gaming.IncludeDiscord {
			apps = append(apps, rulesFor("discord", Presets["discord"])...)
		}
		s.Mode = store.ModeGaming
		if len(game) > 0 {
			s.Split = store.SplitTunnel{Mode: store.SplitInclude, Apps: apps}
		} else {
			// No known program: route everything but keep Iranian sites direct.
			s.Split = store.SplitTunnel{Mode: store.SplitOff, BypassIranDomains: true, BypassIranIPs: true}
		}
		// Blocking all other traffic would cut the game's own launcher and
		// voice chat; the kill switch stays off in gaming mode.
		s.KillSwitch = false
		s.AutoReconnect = true
	case store.ModeCustom:
		s.Mode = store.ModeCustom
	default:
		return s, rpcErr("bad_request", "unknown mode %q", p.Mode)
	}
	old := c.Settings.Get()
	saved, err := c.Settings.Set(s)
	if err != nil {
		return saved, err
	}
	c.Bus.Publish("settings", saved)
	c.settingsChanged(old, saved)
	return saved, nil
}

// qualityCache keeps the last probe result of each profile for smart
// connect and failover.
type qualityCache struct {
	mu      sync.Mutex
	results map[string]ProbeResult
}

func (q *qualityCache) put(r ProbeResult) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.results == nil {
		q.results = map[string]ProbeResult{}
	}
	q.results[r.ID] = r
}

func (q *qualityCache) get(id string) (ProbeResult, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	r, ok := q.results[id]
	return r, ok
}

// qualityMaxAge is how long probe results are trusted by smart connect.
var qualityMaxAge = 10 * time.Minute

// rankProfiles orders profiles best first using fresh probe results,
// probing the stale ones first. Profiles in skip are left out.
func (c *Core) rankProfiles(ctx context.Context, skip map[string]bool) []ProbeResult {
	var stale []string
	var ids []string
	for _, p := range c.Store.List() {
		if skip[p.ID] {
			continue
		}
		ids = append(ids, p.ID)
		if r, ok := c.quality.get(p.ID); !ok || time.Since(r.At) > qualityMaxAge {
			stale = append(stale, p.ID)
		}
	}
	if len(stale) > 0 {
		c.Bus.Publish("smart", map[string]any{"state": "testing", "count": len(stale)})
		c.runProbes(ctx, stale, func(r ProbeResult) { c.Bus.Publish("probe", r) })
	}
	var out []ProbeResult
	for _, id := range ids {
		if r, ok := c.quality.get(id); ok && r.OK {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return probeBetter(out[i], out[j]) })
	return out
}

// probeBetter ranks probe results: quality score through the tunnel,
// then the request latency; results without a quality measurement (TCP
// connect only, for OpenVPN without test connections) rank after measured
// ones.
func probeBetter(a, b ProbeResult) bool {
	qa, qb := a.Quality != nil && a.Quality.OK, b.Quality != nil && b.Quality.OK
	if qa != qb {
		return qa
	}
	if qa && a.Quality.Score != b.Quality.Score {
		return a.Quality.Score < b.Quality.Score
	}
	return a.LatencyMs < b.LatencyMs
}

// SmartParams are the parameters of tunnel.smartConnect.
type SmartParams struct {
	GameID   string `json:"gameId"`
	RegionID string `json:"regionId"`
}

// smartConnect picks the best profile (for a game when given) and connects.
func (c *Core) smartConnect(p SmartParams) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	best := ""
	if p.GameID != "" {
		best = c.bestForGame(ctx, p.GameID, p.RegionID)
	}
	if best == "" {
		if ranked := c.rankProfiles(ctx, nil); len(ranked) > 0 {
			best = ranked[0].ID
		}
	}
	if best == "" {
		c.Bus.Publish("smart", map[string]any{"state": "failed", "error": "no working profile"})
		return
	}
	c.Bus.Publish("smart", map[string]any{"state": "connecting", "profileId": best})
	if err := c.Manager.Connect(best); err != nil {
		c.Bus.Publish("smart", map[string]any{"state": "failed", "error": err.Error()})
	}
}

// bestForGame returns the profile with the lowest ping to a game region,
// testing when the last ranking is older than qualityMaxAge.
func (c *Core) bestForGame(ctx context.Context, gameID, regionID string) string {
	g, err := c.games.catalog.Game(ctx, gameID)
	if err != nil {
		return ""
	}
	region, err := findRegion(g, regionID)
	if err != nil {
		return ""
	}
	key := g.ID + "/" + region.ID
	c.games.mu.Lock()
	rk, ok := c.games.last[key]
	c.games.mu.Unlock()
	if !ok || time.Since(rk.At) > qualityMaxAge {
		c.Bus.Publish("smart", map[string]any{"state": "testing", "gameId": g.ID, "regionId": region.ID})
		var entries []GameEntry
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, 3)
		for _, pr := range c.Store.List() {
			wg.Add(1)
			go func(id string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				prb, release, err := c.profileProber(ctx, id)
				if err != nil {
					return
				}
				defer release()
				r := gameping.MeasureRegion(ctx, prb, region, gameping.Options{})
				mu.Lock()
				entries = append(entries, GameEntry{ProfileID: id, Result: r})
				mu.Unlock()
			}(pr.ID)
		}
		wg.Wait()
		gameping.Sort(entries, func(e GameEntry) gameping.Result { return e.Result })
		rk = GameRanking{GameID: g.ID, RegionID: region.ID, At: time.Now().UTC(), Entries: entries}
		c.games.mu.Lock()
		c.games.last[key] = rk
		c.games.mu.Unlock()
		c.Bus.Publish("gametest", map[string]any{"state": "done", "gameId": g.ID, "regionId": region.ID, "ranking": rk})
	}
	for _, e := range rk.Entries {
		if e.Result.OK && e.ProfileID != DirectID {
			return e.ProfileID
		}
	}
	return ""
}

// failover state: profiles tried since the last good connection.
type failoverState struct {
	mu        sync.Mutex
	tried     map[string]bool
	badSince  time.Time
	switching bool
}

// failoverAfter is how long a connection may stay in "reconnecting" before
// another profile is tried.
var failoverAfter = 45 * time.Second

// onFailed handles a session that gave up.
func (c *Core) onFailed(profileID string, err error) {
	s := c.Settings.Get()
	if !s.Failover || !s.AutoReconnect || tunnel.ErrorCode(err) == tunnel.CodeCredentialsRequired {
		return
	}
	c.failover(profileID, "failed")
}

func (c *Core) failover(from, reason string) {
	f := &c.fail
	f.mu.Lock()
	if f.switching {
		f.mu.Unlock()
		return
	}
	f.switching = true
	if f.tried == nil {
		f.tried = map[string]bool{}
	}
	f.tried[from] = true
	skip := map[string]bool{}
	for k := range f.tried {
		skip[k] = true
	}
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.switching = false
		f.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ranked := c.rankProfiles(ctx, skip)
	if len(ranked) == 0 {
		c.Log.Logf("failover: no other working profile")
		f.mu.Lock()
		f.tried = nil
		f.mu.Unlock()
		return
	}
	next := ranked[0].ID
	c.Log.Logf("failover (%s): switching to another profile", reason)
	c.Bus.Publish("notify", map[string]any{"kind": "failover", "data": map[string]any{"from": from, "to": next}})
	if err := c.Manager.Connect(next); err != nil {
		c.Log.Logf("failover connect failed: %v", err)
	}
}

// failoverWatch switches profiles when a connection keeps reconnecting.
func (c *Core) failoverWatch(stop <-chan struct{}) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		st := c.Manager.Status()
		f := &c.fail
		f.mu.Lock()
		switch st.State {
		case tunnel.StateConnected:
			f.tried = nil
			f.badSince = time.Time{}
		case tunnel.StateReconnecting:
			if f.badSince.IsZero() {
				f.badSince = time.Now()
			}
		default:
			f.badSince = time.Time{}
		}
		due := !f.badSince.IsZero() && time.Since(f.badSince) > failoverAfter
		if due {
			f.badSince = time.Time{}
		}
		f.mu.Unlock()
		s := c.Settings.Get()
		if due && s.Failover && s.AutoReconnect {
			go c.failover(st.ProfileID, "unstable")
		}
	}
}

func (c *Core) registerModeMethods() {
	c.methods["mode.apply"] = typed(func(ctx context.Context, p ModeParams) (store.Settings, error) {
		return c.applyMode(ctx, p)
	})
	c.methods["presets.get"] = typed(func(ctx context.Context, p struct {
		Preset string `json:"preset"`
	}) ([]store.AppRule, error) {
		if _, ok := Presets[p.Preset]; !ok {
			return nil, rpcErr("not_found", "unknown preset %q", p.Preset)
		}
		return c.presetApps(p.Preset), nil
	})
	c.methods["tunnel.smartConnect"] = typed(func(ctx context.Context, p SmartParams) (empty, error) {
		go c.smartConnect(p)
		return empty{}, nil
	})
	c.methods["quality.get"] = typed(func(ctx context.Context, _ empty) (map[string]ProbeResult, error) {
		c.quality.mu.Lock()
		defer c.quality.mu.Unlock()
		out := map[string]ProbeResult{}
		for k, v := range c.quality.results {
			out[k] = v
		}
		return out, nil
	})
}
