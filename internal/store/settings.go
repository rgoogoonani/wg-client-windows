package store

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Split tunnel modes.
const (
	SplitOff     = "off"     // every app uses the VPN (or what the config routes)
	SplitInclude = "include" // only the selected apps use the VPN
	SplitExclude = "exclude" // every app except the selected ones uses the VPN
)

// AppRule selects an application for split tunnelling.
type AppRule struct {
	// Kind is "exe" (full path of a program), "folder" (every program inside
	// a folder, e.g. a game library) or "name" (an executable file name).
	Kind  string `json:"kind"`
	Value string `json:"value"`
	// Label is a friendly name shown in the UI.
	Label string `json:"label,omitempty"`
	// Preset groups rules added from a preset ("games", "discord", ...).
	Preset string `json:"preset,omitempty"`
}

// SplitTunnel configures per-application routing.
type SplitTunnel struct {
	Mode string `json:"mode"`
	// Apps is the one list of selected programs, for every mode.
	Apps []AppRule `json:"apps"`
	// LastMode is the mode that used Apps last while Mode is "off": programs
	// kept out of the VPN must not become the ones that use it.
	LastMode string `json:"lastMode,omitempty"`
	// BypassIranDomains resolves and routes .ir domains outside the VPN.
	BypassIranDomains bool `json:"bypassIranDomains"`
	// BypassIranIPs routes Iranian IP ranges outside the VPN.
	BypassIranIPs bool `json:"bypassIranIps"`
}

// AppsFor tells what the selected programs are for: SplitInclude,
// SplitExclude or, when they were never used, "" or SplitOff.
func (s SplitTunnel) AppsFor() string {
	if s.Mode == SplitOff {
		return s.LastMode
	}
	return s.Mode
}

// Usage modes.
const (
	ModeEveryday = "everyday"
	ModeGaming   = "gaming"
	ModeCustom   = "custom"
)

// Gaming configures gaming mode. The programs that use the VPN in it are
// the ones in SplitTunnel.Apps.
type Gaming struct {
	// GameID and RegionID choose the servers of the ping test.
	GameID   string `json:"gameId,omitempty"`
	RegionID string `json:"regionId,omitempty"`
	// ListStarted is set once gaming mode has put the known games on the
	// list of selected programs; from then on the list is the user's.
	ListStarted bool `json:"listStarted,omitempty"`
	// Apps wait here to join the selected programs when gaming mode starts:
	// the list of the last time, put aside for one of excluded programs, or
	// games picked in a version that kept its own list for gaming mode.
	Apps []AppRule `json:"apps,omitempty"`
	// IncludeDiscord puts Discord on the list together with the games.
	IncludeDiscord bool `json:"includeDiscord"`
	// PauseBackground stops list refreshes, update checks and probes while
	// connected in gaming mode.
	PauseBackground bool `json:"pauseBackground"`
	// QuietNotifications keeps only critical notifications.
	QuietNotifications bool `json:"quietNotifications"`
}

// Settings are the user's preferences. Defaults are chosen so that a user who
// never opens the settings page gets a safe, working setup.
type Settings struct {
	Language       string      `json:"language"` // "fa" or "en"
	Theme          string      `json:"theme"`    // "dark", "light" or "system"
	AutoConnect    bool        `json:"autoConnect"`
	LastProfileID  string      `json:"lastProfileId,omitempty"`
	KillSwitch     bool        `json:"killSwitch"`
	AutoReconnect  bool        `json:"autoReconnect"`
	CustomDNS      []string    `json:"customDns,omitempty"`
	UseCustomDNS   bool        `json:"useCustomDns"`
	BlockIPv6      bool        `json:"blockIpv6"`
	Split          SplitTunnel `json:"split"`
	Notifications  bool        `json:"notifications"`
	CheckUpdates   bool        `json:"checkUpdates"`
	AllowLAN       bool        `json:"allowLan"`
	MTUOverride    int         `json:"mtuOverride,omitempty"`
	OnboardingDone bool        `json:"onboardingDone"`
	// Mode is the usage mode the settings were set up for.
	Mode   string `json:"mode"`
	Gaming Gaming `json:"gaming"`
	// Failover connects the next best profile when the current one fails.
	Failover bool `json:"failover"`
	// BeforeGaming is what gaming mode replaced, to be brought back after.
	BeforeGaming *BeforeGaming `json:"beforeGaming,omitempty"`
}

// BeforeGaming holds the settings gaming mode takes over.
type BeforeGaming struct {
	KillSwitch bool `json:"killSwitch"`
	// Split has programs only when they were excluded ones, or when a
	// version with a separate gaming list wrote it.
	Split SplitTunnel `json:"split"`
}

// DefaultSettings returns the initial settings.
func DefaultSettings() Settings {
	return Settings{
		Language:      "fa",
		Theme:         "dark",
		AutoReconnect: true,
		KillSwitch:    false,
		BlockIPv6:     true,
		AllowLAN:      true,
		Notifications: true,
		CheckUpdates:  true,
		CustomDNS:     []string{"1.1.1.1", "8.8.8.8"},
		Split:         SplitTunnel{Mode: SplitOff, BypassIranDomains: true, BypassIranIPs: true},
		Mode:          ModeEveryday,
		Gaming:        Gaming{IncludeDiscord: true, PauseBackground: true, QuietNotifications: true},
		Failover:      true,
		AutoConnect:   false,
	}
}

// DNSServers returns the user's own DNS servers; none when they are turned
// off or invalid.
func (s Settings) DNSServers() []netip.Addr {
	if !s.UseCustomDNS {
		return nil
	}
	var out []netip.Addr
	for _, d := range s.CustomDNS {
		if a, err := netip.ParseAddr(strings.TrimSpace(d)); err == nil {
			out = append(out, a.Unmap())
		}
	}
	return out
}

// Normalize fixes invalid values in place.
func (s *Settings) Normalize() {
	if s.Language != "en" {
		s.Language = "fa"
	}
	switch s.Theme {
	case "dark", "light", "system":
	default:
		s.Theme = "dark"
	}
	switch s.Split.Mode {
	case SplitInclude, SplitExclude:
	default:
		s.Split.Mode = SplitOff
	}
	apps := s.Split.Apps[:0]
	seen := map[string]bool{}
	for _, a := range s.Split.Apps {
		a.Value = strings.TrimSpace(a.Value)
		switch a.Kind {
		case "exe", "folder", "name":
		default:
			continue
		}
		k := a.Kind + "|" + strings.ToLower(a.Value)
		if a.Value == "" || seen[k] {
			continue
		}
		seen[k] = true
		if strings.HasPrefix(a.Preset, "game:") {
			a.Preset = "games" // older versions added one game at a time
		}
		apps = append(apps, a)
	}
	s.Split.Apps = apps
	switch s.Mode {
	case ModeEveryday, ModeGaming, ModeCustom:
	default:
		s.Mode = ModeCustom
	}
	if s.MTUOverride != 0 && (s.MTUOverride < 576 || s.MTUOverride > 9000) {
		s.MTUOverride = 0
	}
}

// SettingsStore persists Settings as JSON.
type SettingsStore struct {
	path string
	mu   sync.Mutex
	cur  Settings
}

// OpenSettings loads settings from dir/settings.json.
func OpenSettings(dir string) (*SettingsStore, error) {
	ss := &SettingsStore{path: filepath.Join(dir, "settings.json"), cur: DefaultSettings()}
	b, err := os.ReadFile(ss.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		s := DefaultSettings()
		if json.Unmarshal(b, &s) == nil {
			ss.cur = s
		} else {
			_ = os.Rename(ss.path, ss.path+".corrupt") // kept for inspection
		}
	}
	ss.cur.Normalize()
	return ss, nil
}

// Get returns a copy of the current settings.
func (ss *SettingsStore) Get() Settings {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.cur.clone()
}

func (s Settings) clone() Settings {
	s.CustomDNS = append([]string(nil), s.CustomDNS...)
	s.Split.Apps = append([]AppRule(nil), s.Split.Apps...)
	s.Gaming.Apps = append([]AppRule(nil), s.Gaming.Apps...)
	if s.BeforeGaming != nil {
		b := *s.BeforeGaming
		b.Split.Apps = append([]AppRule(nil), b.Split.Apps...)
		s.BeforeGaming = &b
	}
	return s
}

// Change applies fn to the settings and saves the result, as one step: two
// changes at the same time cannot undo each other. When fn fails, nothing
// changes.
func (ss *SettingsStore) Change(fn func(*Settings) error) (old, cur Settings, err error) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	old = ss.cur.clone()
	s := ss.cur.clone()
	if err := fn(&s); err != nil {
		return old, old, err
	}
	s.Normalize()
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return old, old, err
	}
	if err := WriteFileAtomic(ss.path, b, 0o600); err != nil {
		return old, old, err
	}
	ss.cur = s
	return old, s.clone(), nil
}

// Set replaces the settings.
func (ss *SettingsStore) Set(s Settings) (Settings, error) {
	_, cur, err := ss.Change(func(p *Settings) error { *p = s.clone(); return nil })
	return cur, err
}

// Update is Change for changes that cannot fail.
func (ss *SettingsStore) Update(fn func(*Settings)) (Settings, error) {
	_, cur, err := ss.Change(func(p *Settings) error { fn(p); return nil })
	return cur, err
}
