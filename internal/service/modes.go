package service

import (
	"context"
	"reflect"
	"strings"

	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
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

// applyGaming sends only the game (and Discord) through the VPN.
func applyGaming(s *store.Settings, game gameping.Game) error {
	picked := gamingApps(s.Gaming.Apps)
	s.Gaming.Apps = picked
	if s.Gaming.GameID == "" && len(picked) == 0 {
		return rpcErr("bad_request", "choose a game first")
	}
	apps := append([]store.AppRule(nil), picked...)
	if s.Gaming.GameID != "" && game.Processes != nil {
		apps = append(apps, rulesFor("game:"+game.ID, game.Processes.Windows)...)
	}
	if s.Mode != store.ModeGaming {
		s.BeforeGaming = &store.BeforeGaming{KillSwitch: s.KillSwitch, Split: s.Split}
	}
	s.Mode = store.ModeGaming
	if len(apps) > 0 {
		if s.Gaming.IncludeDiscord {
			apps = append(apps, rulesFor("discord", Presets["discord"])...)
		}
		s.Split = store.SplitTunnel{Mode: store.SplitInclude, Apps: apps}
	} else {
		// No known program: route everything but keep Iranian sites direct.
		s.Split = store.SplitTunnel{Mode: store.SplitOff, BypassIranDomains: true, BypassIranIPs: true}
	}
	// Blocking all other traffic would cut the game's own launcher and
	// voice chat; the kill switch stays off in gaming mode.
	s.KillSwitch = false
	s.AutoReconnect = true
	return nil
}

// leaveGaming brings back what gaming mode had replaced.
func leaveGaming(s *store.Settings) {
	if b := s.BeforeGaming; b != nil && s.Mode == store.ModeGaming {
		s.KillSwitch, s.Split = b.KillSwitch, b.Split
	}
	s.BeforeGaming = nil
}

// splitEdited drops the usage mode when the user's own split tunnel rules no
// longer do what the mode says.
func splitEdited(old store.Settings, s *store.Settings) {
	if reflect.DeepEqual(old.Split, s.Split) || old.Mode != s.Mode {
		return
	}
	switch s.Mode {
	case store.ModeEveryday:
		if s.Split.Mode == store.SplitOff && s.Split.BypassIranDomains && s.Split.BypassIranIPs {
			return
		}
	case store.ModeGaming:
		if s.Split.Mode == store.SplitInclude {
			return // more or fewer programs next to the game
		}
		if s.BeforeGaming != nil {
			s.KillSwitch = s.BeforeGaming.KillSwitch
		}
	}
	s.Mode, s.BeforeGaming = store.ModeCustom, nil
}

// applyMode rewrites the settings for a usage mode.
func (c *Core) applyMode(ctx context.Context, p ModeParams) (store.Settings, error) {
	// The list of game servers may have to be downloaded: do that before
	// touching the settings.
	var game gameping.Game
	if p.Mode == store.ModeGaming {
		id := c.Settings.Get().Gaming.GameID
		if p.Gaming != nil {
			id = p.Gaming.GameID
		}
		if id != "" {
			g, err := c.games.catalog.Game(ctx, id)
			if err != nil {
				return store.Settings{}, rpcErr("not_found", "%v", err)
			}
			game = g
		}
	}
	return c.changeSettings(func(s *store.Settings) error {
		switch p.Mode {
		case store.ModeEveryday:
			leaveGaming(s)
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
			return applyGaming(s, game)
		case store.ModeCustom:
			leaveGaming(s)
			s.Mode = store.ModeCustom
		default:
			return rpcErr("bad_request", "unknown mode %q", p.Mode)
		}
		return nil
	})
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
		c.background(func() { c.smartConnect(p) })
		return empty{}, nil
	})
	c.methods["quality.get"] = typed(func(ctx context.Context, _ empty) (map[string]ProbeResult, error) {
		return c.quality.all(), nil
	})
}
