package service

import (
	"context"
	"reflect"
	"slices"
	"strings"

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
	rules := rulesFor(preset, Presets[preset])
	if preset == "games" {
		rules = append(rules, c.gameApps()...)
	}
	return rules
}

// gameApps are the programs of every game on the shared list, without the
// launchers: those also download games, which need not use the VPN.
func (c *Core) gameApps() []store.AppRule {
	var names []string
	for _, g := range c.games.catalog.Info().Games {
		if g.Processes != nil {
			names = append(names, g.Processes.Windows...)
		}
	}
	return rulesFor("games", names)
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

// applyGaming sends only the selected programs through the VPN. The list is
// the one of the split tunnel page; the first time, the known games and
// Discord are put on it.
func (c *Core) applyGaming(s *store.Settings) {
	entering := s.Mode != store.ModeGaming
	apps := s.Split.Apps
	if entering {
		before := store.BeforeGaming{KillSwitch: s.KillSwitch, Split: s.Split}
		if s.Split.AppsFor() == store.SplitExclude {
			apps = nil // these stay out of the VPN and come back afterwards
		} else {
			before.Split.Apps = nil
		}
		s.BeforeGaming = &before
		s.Split = store.SplitTunnel{} // Iranian addresses too, for these programs
		apps = append(apps, s.Gaming.Apps...)
	}
	start := !s.Gaming.ListStarted || entering && len(apps) == 0
	if start || slices.ContainsFunc(apps, func(r store.AppRule) bool { return r.Preset == "games" }) {
		apps = append(apps, c.gameApps()...) // also games that are new on the list
	}
	if start && entering && s.Gaming.IncludeDiscord {
		apps = append(apps, c.presetApps("discord")...)
	}
	s.Gaming.Apps, s.Gaming.ListStarted = nil, true
	s.Mode = store.ModeGaming
	s.Split.Mode, s.Split.Apps = store.SplitInclude, apps
	// Blocking all other traffic would cut the game's own launcher and
	// voice chat; the kill switch stays off in gaming mode.
	s.KillSwitch = false
	s.AutoReconnect = true
}

// upgradeGaming brings gaming mode of a version with its own list of games to
// the one list: the game chosen for the ping test no longer changes what uses
// the VPN, so every known game has to be on it.
func (c *Core) upgradeGaming() {
	if s := c.Settings.Get(); s.Mode != store.ModeGaming || s.Gaming.ListStarted {
		return
	}
	if _, err := c.Settings.Update(c.applyGaming); err != nil {
		c.Log.Logf("settings of gaming mode: %v", err)
	}
}

// leaveGaming brings back what gaming mode had replaced. The selected
// programs stay as they are, unless they had replaced excluded ones.
func leaveGaming(s *store.Settings) {
	if b := s.BeforeGaming; b != nil && s.Mode == store.ModeGaming {
		apps := s.Split.Apps
		s.KillSwitch, s.Split = b.KillSwitch, b.Split
		if b.Split.AppsFor() == store.SplitExclude {
			s.Gaming.Apps = apps
		} else {
			s.Split.Apps = append(apps, b.Split.Apps...)
		}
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
			return // the list is the user's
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
	if p.Mode == store.ModeGaming && p.Gaming != nil && p.Gaming.GameID != "" {
		if _, err := c.games.catalog.Game(ctx, p.Gaming.GameID); err != nil {
			return store.Settings{}, rpcErr("not_found", "%v", err)
		}
	}
	return c.changeSettings(func(s *store.Settings) error {
		switch p.Mode {
		case store.ModeEveryday:
			leaveGaming(s)
			s.Mode = store.ModeEveryday
			s.Split = store.SplitTunnel{Mode: store.SplitOff, Apps: s.Split.Apps, LastMode: s.Split.AppsFor(), BypassIranDomains: true, BypassIranIPs: true}
			// The kill switch stays a separate choice: with failover a dead
			// config is replaced quickly, and beginners read a blocked
			// connection as "the internet is broken".
			s.AutoConnect = true
			s.AutoReconnect = true
			s.Failover = true
		case store.ModeGaming:
			if p.Gaming != nil {
				g := *p.Gaming
				g.Apps, g.ListStarted = s.Gaming.Apps, s.Gaming.ListStarted
				s.Gaming = g
			}
			c.applyGaming(s)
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
