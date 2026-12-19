package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"sync"

	"github.com/rgoogoonani/wg-client-windows/internal/app"
)

// The tray icon and desktop notifications live in Go, outside the web UI,
// so they carry their own short texts in both languages.

var trayText = map[string]map[string]string{
	"fa": {
		"connected":    "وصل است",
		"connecting":   "در حال اتصال…",
		"reconnecting": "در حال اتصال دوباره…",
		"disconnected": "وصل نیست",
		"error":        "اتصال ناموفق",
		"connect":      "اتصال",
		"disconnect":   "قطع اتصال",
		"smart":        "اتصال هوشمند",
		"configs":      "کانفیگ‌ها",
		"open":         "باز کردن Green Ping Client",
		"quit":         "خروج",
		"serviceDown":  "سرویس Green Ping Client اجرا نیست",

		"n.connected":    "به «%s» وصل شدید",
		"n.reconnected":  "اتصال «%s» دوباره برقرار شد",
		"n.disconnected": "اتصال «%s» قطع شد",
		"n.quota80":      "۸۰٪ حجم «%s» مصرف شد",
		"n.quota100":     "حجم «%s» تمام شد",
		"n.failover":     "کانفیگ قبلی کار نکرد؛ به «%s» وصل شدید",
	},
	"en": {
		"connected":    "Connected",
		"connecting":   "Connecting…",
		"reconnecting": "Reconnecting…",
		"disconnected": "Not connected",
		"error":        "Connection failed",
		"connect":      "Connect",
		"disconnect":   "Disconnect",
		"smart":        "Smart connect (fastest)",
		"configs":      "Configs",
		"open":         "Open Green Ping Client",
		"quit":         "Quit",
		"serviceDown":  "The Green Ping Client service is not running",

		"n.connected":    "Connected to “%s”",
		"n.reconnected":  "“%s” is connected again",
		"n.disconnected": "“%s” was disconnected",
		"n.quota80":      "80%% of the data limit of “%s” is used",
		"n.quota100":     "The data limit of “%s” is used up",
		"n.failover":     "The previous config stopped working; switched to “%s”",
	},
}

// trayState is what the tray shows, updated from service events.
type trayState struct {
	mu        sync.Mutex
	serviceUp bool
	lang      string
	state     string
	profileID string
	profile   string
	profiles  []trayProfile
}

type trayProfile struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Order int    `json:"order"`
}

// trayView is one rendering of the tray: icon, tooltip and menu.
type trayView struct {
	Icon    string // off, on, busy, err
	Tooltip string
	Status  string
	Busy    bool
	Active  bool // connected or on the way: the button disconnects
	Configs []trayProfile
	Current string
	Labels  map[string]string
}

func (t *trayState) text(key string) string {
	l := t.lang
	if _, ok := trayText[l]; !ok {
		l = "fa"
	}
	return trayText[l][key]
}

// apply updates the state from a service event; it reports whether the tray
// must be redrawn.
func (t *trayState) apply(typ string, data json.RawMessage) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch typ {
	case "service":
		var v struct {
			Up bool `json:"up"`
		}
		_ = json.Unmarshal(data, &v)
		t.serviceUp = v.Up
		return true
	case "status":
		var v struct {
			State       string `json:"state"`
			ProfileID   string `json:"profileId"`
			ProfileName string `json:"profileName"`
		}
		if json.Unmarshal(data, &v) != nil {
			return false
		}
		changed := v.State != t.state || v.ProfileID != t.profileID || v.ProfileName != t.profile
		t.state, t.profileID, t.profile = v.State, v.ProfileID, v.ProfileName
		return changed
	case "settings":
		var v struct {
			Language string `json:"language"`
		}
		if json.Unmarshal(data, &v) != nil || v.Language == "" || v.Language == t.lang {
			return false
		}
		t.lang = v.Language
		return true
	}
	return false
}

func (t *trayState) setProfiles(ps []trayProfile) {
	sort.SliceStable(ps, func(i, j int) bool { return ps[i].Order < ps[j].Order })
	t.mu.Lock()
	t.profiles = ps
	t.mu.Unlock()
}

func (t *trayState) view() trayView {
	t.mu.Lock()
	defer t.mu.Unlock()
	v := trayView{Icon: "off", Configs: append([]trayProfile(nil), t.profiles...), Current: t.profileID, Labels: map[string]string{}}
	for _, k := range []string{"connect", "disconnect", "smart", "configs", "open", "quit"} {
		v.Labels[k] = t.text(k)
	}
	state := t.state
	if state == "" {
		state = "disconnected"
	}
	switch state {
	case "connected":
		v.Icon, v.Active = "on", true
	case "connecting", "reconnecting", "disconnecting":
		v.Icon, v.Active, v.Busy = "busy", true, true
	case "error":
		v.Icon = "err"
	}
	v.Status = t.text(state)
	if v.Status == "" {
		v.Status = t.text("disconnected")
	}
	if !t.serviceUp {
		v.Icon, v.Status, v.Active = "err", t.text("serviceDown"), false
	}
	if t.profile != "" && (state == "connected" || v.Busy) && t.serviceUp {
		v.Status += ": " + t.profile
	}
	v.Tooltip = app.Name + " · " + v.Status
	if r := []rune(v.Tooltip); len(r) > 120 { // the shell limit is 128
		v.Tooltip = string(r[:120]) + "…"
	}
	return v
}

// notification turns a "notify" event into a title and body (empty: none).
func (t *trayState) notification(data json.RawMessage, nameOf func(id string) string) (string, string) {
	var v struct {
		Kind string `json:"kind"`
		Data struct {
			Profile string `json:"profile"`
			To      string `json:"to"`
		} `json:"data"`
	}
	if json.Unmarshal(data, &v) != nil {
		return "", ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	name := v.Data.Profile
	if v.Kind == "failover" && nameOf != nil {
		name = nameOf(v.Data.To)
	}
	tmpl := t.text("n." + v.Kind)
	if tmpl == "" || name == "" {
		return "", ""
	}
	return app.Name, fmt.Sprintf(tmpl, name)
}
