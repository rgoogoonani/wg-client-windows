// Package service implements the privileged background service: it owns
// profiles, settings, statistics and the VPN connection, and exposes them to
// the UI through a small JSON RPC API.
package service

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/app"
	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
	"github.com/rgoogoonani/wg-client-windows/internal/importer"
	"github.com/rgoogoonani/wg-client-windows/internal/stats"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// Options configure a Core.
type Options struct {
	DataDir   string
	Protector store.Protector
	Driver    tunnel.Driver
	// IPInfo overrides the public IP lookup (tests).
	IPInfo func(ctx context.Context, c tunnel.Conn) (string, string, time.Duration, error)
	// Platform specific extras reported by app.info.
	Extras func() map[string]any
	// Gateway overrides the default router lookup (tests).
	Gateway func() (netip.Addr, error)
	// Bypass overrides the prober used for measurements outside the VPN.
	Bypass func() gameping.Prober
	// HTTPClient is used for list downloads (default: a 20 s client).
	HTTPClient *http.Client
	// ProbeOVPN starts an OpenVPN profile for measurements only, next to
	// whatever is connected (nil: OpenVPN profiles are measured only
	// while connected). The connection is up once Snapshot().Up is set.
	ProbeOVPN func(ctx context.Context, req *tunnel.Request) (tunnel.Conn, error)
}

// Core wires everything together.
type Core struct {
	Store    *store.Store
	Settings *store.SettingsStore
	Stats    *stats.Recorder
	Manager  *tunnel.Manager
	Bus      *Bus
	Log      *Logger
	opts     Options

	methods map[string]handler

	probeMu     sync.Mutex
	probeCancel context.CancelFunc
	// ovpnProbes limits OpenVPN test connections (each needs an adapter).
	ovpnProbes chan struct{}
	subs       *subscriptionUpdater
	games      *gameState
	pathmon    pathMonitor
	quality    qualityCache
	fail       failoverState
	stopLoops  chan struct{}
}

// New opens the data directory and prepares the service.
func New(opts Options) (*Core, error) {
	logger := NewLogger(filepath.Join(opts.DataDir, "logs"))
	st, err := store.Open(filepath.Join(opts.DataDir, "profiles"), opts.Protector)
	if err != nil {
		return nil, fmt.Errorf("opening profiles: %w", err)
	}
	ss, err := store.OpenSettings(opts.DataDir)
	if err != nil {
		return nil, fmt.Errorf("opening settings: %w", err)
	}
	rec, err := stats.NewRecorder(filepath.Join(opts.DataDir, "stats"))
	if err != nil {
		return nil, fmt.Errorf("opening statistics: %w", err)
	}
	c := &Core{Store: st, Settings: ss, Stats: rec, Bus: NewBus(), Log: logger, opts: opts, ovpnProbes: make(chan struct{}, OVPNProbeSlots)}
	ipinfo := opts.IPInfo
	if ipinfo == nil {
		ipinfo = CloudflareTrace
	}
	c.Manager = &tunnel.Manager{
		Store:    st,
		Settings: ss,
		Stats:    rec,
		Driver:   opts.Driver,
		Logf:     logger.Logf,
		IPInfo:   ipinfo,
		OnStatus: func(s tunnel.Status) { c.Bus.Publish("status", s) },
		OnNotify: func(kind string, data map[string]any) {
			s := c.Settings.Get()
			if !s.Notifications {
				return
			}
			// Gaming mode keeps only what the player must know.
			if s.Mode == store.ModeGaming && s.Gaming.QuietNotifications && kind != tunnel.NotifyDisconnected && kind != tunnel.NotifyQuota100 {
				return
			}
			c.Bus.Publish("notify", map[string]any{"kind": kind, "data": data})
		},
	}
	c.games = newGameState(opts.DataDir, opts.HTTPClient)
	c.registerMethods()
	c.registerGameMethods()
	c.registerMonitorMethods()
	c.registerModeMethods()
	c.Manager.OnFailed = c.onFailed
	c.subs = newSubscriptionUpdater(c)
	c.stopLoops = make(chan struct{})
	return c, nil
}

// Start begins background work and performs the auto-connect.
func (c *Core) Start() {
	c.Log.Logf("%s %s service starting on %s/%s", app.Name, app.Version, runtime.GOOS, runtime.GOARCH)
	c.loadIranList()
	c.Manager.Start()
	c.subs.start()
	go c.refreshGamesLoop(c.stopLoops)
	go c.failoverWatch(c.stopLoops)
	s := c.Settings.Get()
	if s.AutoConnect && s.LastProfileID != "" {
		if _, err := c.Store.Get(s.LastProfileID); err == nil {
			c.Log.Logf("auto-connecting to the last used profile")
			if err := c.Manager.Connect(s.LastProfileID); err != nil {
				c.Log.Logf("auto-connect failed: %v", err)
			}
		}
	}
}

// Stop disconnects and saves everything.
func (c *Core) Stop() {
	close(c.stopLoops)
	c.stopMonitor(true)
	c.games.mu.Lock()
	if c.games.cancel != nil {
		c.games.cancel()
	}
	c.games.mu.Unlock()
	c.subs.stop()
	c.probeMu.Lock()
	if c.probeCancel != nil {
		c.probeCancel()
	}
	c.probeMu.Unlock()
	c.Manager.Close()
	_ = c.Stats.Flush()
	c.Log.Logf("service stopped")
	c.Log.Close()
}

// backgroundPaused reports whether gaming mode asked to keep the network
// quiet (no list refreshes, update checks or scheduled probes).
func (c *Core) backgroundPaused() bool {
	s := c.Settings.Get()
	return s.Mode == store.ModeGaming && s.Gaming.PauseBackground && c.Manager.Status().State == tunnel.StateConnected
}

func usesSplit(s store.Settings) bool {
	return s.Split.Mode == store.SplitInclude || s.Split.Mode == store.SplitExclude || s.Split.BypassIranIPs
}

// settingsChanged applies routing changes to a live connection: rules of
// the split engine are swapped in place, anything else reconnects.
func (c *Core) settingsChanged(old, cur store.Settings) {
	conn, id := c.Manager.ActiveConn()
	if conn == nil {
		return
	}
	routing := func(s store.Settings) string {
		b, _ := json.Marshal([]any{s.KillSwitch, s.BlockIPv6, s.AllowLAN, s.CustomDNS, s.UseCustomDNS, s.MTUOverride, usesSplit(s)})
		return string(b)
	}
	splitJSON := func(s store.Settings) string { b, _ := json.Marshal(s.Split); return string(b) }
	if routing(old) == routing(cur) {
		if splitJSON(old) != splitJSON(cur) {
			if r, ok := conn.(interface{ SetRules(*tunnel.Request) }); ok {
				r.SetRules(&tunnel.Request{ProfileID: id, Settings: cur})
				c.Log.Logf("split tunnel rules updated")
			}
		}
		return
	}
	c.Log.Logf("routing settings changed; reconnecting")
	if err := c.Manager.Connect(id); err != nil {
		c.Log.Logf("reconnect failed: %v", err)
	}
}

// RPCError is returned to the UI with a stable code.
type RPCError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *RPCError) Error() string { return e.Message }

// ErrorCode implements the interface the IPC layer uses for error codes.
func (e *RPCError) ErrorCode() string { return e.Code }

func rpcErr(code, format string, args ...any) error {
	return &RPCError{Code: code, Message: fmt.Sprintf(format, args...)}
}

type handler func(ctx context.Context, params json.RawMessage) (any, error)

func typed[P any, R any](fn func(ctx context.Context, p P) (R, error)) handler {
	return func(ctx context.Context, raw json.RawMessage) (any, error) {
		var p P
		if len(raw) > 0 && string(raw) != "null" {
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, rpcErr("bad_request", "invalid parameters: %v", err)
			}
		}
		return fn(ctx, p)
	}
}

// Call dispatches one RPC.
func (c *Core) Call(ctx context.Context, method string, params json.RawMessage) (any, error) {
	h, ok := c.methods[method]
	if !ok {
		return nil, rpcErr("unknown_method", "unknown method %q", method)
	}
	res, err := h(ctx, params)
	if err != nil {
		var re *RPCError
		if errors.As(err, &re) {
			return nil, re
		}
		if errors.Is(err, store.ErrNotFound) {
			return nil, &RPCError{Code: "not_found", Message: err.Error()}
		}
		return nil, &RPCError{Code: tunnel.ErrorCode(err), Message: err.Error()}
	}
	return res, nil
}

type empty struct{}

type idParam struct {
	ID string `json:"id"`
}

type idsParam struct {
	IDs []string `json:"ids"`
}

// ProfileView is a profile plus its usage, as shown in lists.
type ProfileView struct {
	store.Profile
	Today     uint64 `json:"today"`
	Month     uint64 `json:"month"`
	Total     uint64 `json:"total"`
	QuotaUsed uint64 `json:"quotaUsed,omitempty"`
}

func (c *Core) view(p store.Profile) ProfileView {
	s := c.Stats.Summary(p.ID)
	v := ProfileView{Profile: p, Today: s.Today.Total(), Month: s.Month.Total(), Total: s.Total.Total()}
	if p.Quota != nil && p.Quota.LimitBytes > 0 {
		if p.Quota.Period == "month" {
			v.QuotaUsed = c.Stats.UsageSince(p.ID, c.Stats.QuotaPeriodStart(p.Quota.ResetDay)).Total()
		} else {
			v.QuotaUsed = s.Total.Total()
		}
	}
	return v
}

// ImportFile is a file sent by the UI.
type ImportFile struct {
	Path string `json:"path"`
	Data string `json:"data"` // base64
}

// ImportParams are the parameters of profiles.import.
type ImportParams struct {
	Files []ImportFile `json:"files"`
	Text  string       `json:"text"`
	// SkipDuplicates ignores configs identical to an existing profile.
	SkipDuplicates *bool `json:"skipDuplicates"`
}

// ImportResult reports an import.
type ImportResult struct {
	Imported   []store.Profile    `json:"imported"`
	Skipped    []importer.Skipped `json:"skipped"`
	Duplicates int                `json:"duplicates"`
}

func (c *Core) importResult(res importer.Result, skipDup bool) (ImportResult, error) {
	out := ImportResult{Skipped: res.Skipped, Imported: []store.Profile{}}
	if out.Skipped == nil {
		out.Skipped = []importer.Skipped{}
	}
	for _, it := range res.Items {
		if skipDup {
			if _, dup := c.Store.FindDuplicate(it.Parsed); dup {
				out.Duplicates++
				continue
			}
		}
		p, err := c.Store.Add(it.Name, it.Parsed)
		if err != nil {
			out.Skipped = append(out.Skipped, importer.Skipped{Source: it.Source, Reason: err.Error()})
			continue
		}
		out.Imported = append(out.Imported, p)
	}
	if len(out.Imported) > 0 {
		c.Bus.Publish("profiles", nil)
		c.Log.Logf("imported %d profile(s), skipped %d, duplicates %d", len(out.Imported), len(out.Skipped), out.Duplicates)
	}
	return out, nil
}

// SettingsPatch is a partial settings update: only present keys change.
type SettingsPatch map[string]json.RawMessage

func (c *Core) registerMethods() {
	c.methods = map[string]handler{
		"app.info": typed(func(ctx context.Context, _ empty) (map[string]any, error) {
			info := map[string]any{"name": app.Name, "version": app.Version, "os": runtime.GOOS, "dataDir": c.opts.DataDir}
			if c.opts.Extras != nil {
				for k, v := range c.opts.Extras() {
					info[k] = v
				}
			}
			return info, nil
		}),
		"status.get": typed(func(ctx context.Context, _ empty) (tunnel.Status, error) {
			return c.Manager.Status(), nil
		}),
		"tunnel.connect": typed(func(ctx context.Context, p idParam) (tunnel.Status, error) {
			if err := c.Manager.Connect(p.ID); err != nil {
				return tunnel.Status{}, err
			}
			return c.Manager.Status(), nil
		}),
		"tunnel.disconnect": typed(func(ctx context.Context, _ empty) (tunnel.Status, error) {
			c.Manager.Disconnect()
			return c.Manager.Status(), nil
		}),
		"tunnel.measure": typed(func(ctx context.Context, _ empty) (tunnel.Status, error) {
			cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()
			return c.Manager.MeasureLatency(cctx)
		}),
		"profiles.list": typed(func(ctx context.Context, _ empty) ([]ProfileView, error) {
			list := c.Store.List()
			out := make([]ProfileView, 0, len(list))
			for _, p := range list {
				out = append(out, c.view(p))
			}
			return out, nil
		}),
		"profiles.get": typed(func(ctx context.Context, p idParam) (map[string]any, error) {
			prof, err := c.Store.Get(p.ID)
			if err != nil {
				return nil, err
			}
			sec, err := c.Store.Secret(p.ID)
			if err != nil {
				return nil, err
			}
			return map[string]any{"profile": c.view(prof), "text": sec.Text, "username": sec.Username, "hasPassword": sec.Password != ""}, nil
		}),
		"profiles.import": typed(func(ctx context.Context, p ImportParams) (ImportResult, error) {
			skipDup := p.SkipDuplicates == nil || *p.SkipDuplicates
			if strings.TrimSpace(p.Text) != "" {
				return c.importResult(importer.Text(p.Text), skipDup)
			}
			var files []importer.File
			total := 0
			for _, f := range p.Files {
				b, err := base64.StdEncoding.DecodeString(f.Data)
				if err != nil {
					return ImportResult{}, rpcErr("bad_request", "file %q is not valid base64", f.Path)
				}
				total += len(b)
				if total > importer.MaxArchiveBytes {
					return ImportResult{}, rpcErr("too_large", "the selected files are too large")
				}
				files = append(files, importer.File{Path: filepath.ToSlash(f.Path), Data: b})
			}
			return c.importResult(importer.Import(files), skipDup)
		}),
		"profiles.update": typed(func(ctx context.Context, p struct {
			ID       string       `json:"id"`
			Name     *string      `json:"name"`
			Favorite *bool        `json:"favorite"`
			Quota    *store.Quota `json:"quota"`
			NoQuota  bool         `json:"noQuota"`
		}) (store.Profile, error) {
			prof, err := c.Store.Update(p.ID, func(pr *store.Profile) error {
				if p.Name != nil {
					pr.Name = importer.SanitizeName(*p.Name)
				}
				if p.Favorite != nil {
					pr.Favorite = *p.Favorite
				}
				if p.NoQuota {
					pr.Quota = nil
				} else if p.Quota != nil {
					q := *p.Quota
					if q.Period != "month" {
						q.Period = "total"
					}
					if q.ResetDay < 1 || q.ResetDay > 28 {
						q.ResetDay = 1
					}
					pr.Quota = &q
				}
				return nil
			})
			if err == nil {
				c.Bus.Publish("profiles", nil)
			}
			return prof, err
		}),
		"profiles.updateConfig": typed(func(ctx context.Context, p struct {
			ID   string `json:"id"`
			Text string `json:"text"`
		}) (store.Profile, error) {
			parsed, err := config.Parse(p.Text, nil)
			if err != nil {
				return store.Profile{}, rpcErr("config_invalid", "%v", err)
			}
			prof, err := c.Store.UpdateConfig(p.ID, parsed, true)
			if err == nil {
				c.Bus.Publish("profiles", nil)
			}
			return prof, err
		}),
		"profiles.validate": typed(func(ctx context.Context, p struct {
			Text string `json:"text"`
		}) (map[string]any, error) {
			parsed, err := config.Parse(p.Text, nil)
			if err != nil {
				return map[string]any{"ok": false, "error": err.Error()}, nil
			}
			return map[string]any{"ok": true, "protocol": parsed.Protocol, "warnings": parsed.Warnings, "server": parsed.Server()}, nil
		}),
		"profiles.setCredentials": typed(func(ctx context.Context, p struct {
			ID          string `json:"id"`
			Username    string `json:"username"`
			Password    string `json:"password"`
			KeyPassword string `json:"keyPassword"`
		}) (empty, error) {
			err := c.Store.SetCredentials(p.ID, p.Username, p.Password, p.KeyPassword)
			if err == nil {
				c.Bus.Publish("profiles", nil)
			}
			return empty{}, err
		}),
		"profiles.delete": typed(func(ctx context.Context, p idsParam) (empty, error) {
			for _, id := range p.IDs {
				if c.Manager.ActiveProfileID() == id {
					c.Manager.Disconnect()
				}
				if err := c.Store.Delete(id); err != nil && !errors.Is(err, store.ErrNotFound) {
					return empty{}, err
				}
				_ = c.Stats.Delete(id)
			}
			c.Bus.Publish("profiles", nil)
			return empty{}, nil
		}),
		"profiles.reorder": typed(func(ctx context.Context, p idsParam) (empty, error) {
			err := c.Store.Reorder(p.IDs)
			if err == nil {
				c.Bus.Publish("profiles", nil)
			}
			return empty{}, err
		}),
		"profiles.export": typed(func(ctx context.Context, p idsParam) (map[string]string, error) {
			return c.exportZip(p.IDs)
		}),
		"stats.series": typed(func(ctx context.Context, p struct {
			ID    string `json:"id"`
			Range string `json:"range"`
		}) ([]stats.Point, error) {
			return c.Stats.Series(p.ID, p.Range)
		}),
		"stats.summary": typed(func(ctx context.Context, p idParam) (stats.Summary, error) {
			return c.Stats.Summary(p.ID), nil
		}),
		"stats.apps": typed(func(ctx context.Context, p struct {
			ID   string `json:"id"`
			Days int    `json:"days"`
		}) ([]stats.AppUsage, error) {
			return c.Stats.Apps(p.ID, p.Days), nil
		}),
		"stats.reset": typed(func(ctx context.Context, p idParam) (empty, error) {
			err := c.Stats.Delete(p.ID)
			c.Bus.Publish("profiles", nil)
			return empty{}, err
		}),
		"settings.get": typed(func(ctx context.Context, _ empty) (store.Settings, error) {
			return c.Settings.Get(), nil
		}),
		"settings.set": typed(func(ctx context.Context, patch SettingsPatch) (store.Settings, error) {
			cur := c.Settings.Get()
			b, _ := json.Marshal(cur)
			var m map[string]json.RawMessage
			_ = json.Unmarshal(b, &m)
			for k, v := range patch {
				m[k] = v
			}
			b, _ = json.Marshal(m)
			var next store.Settings
			if err := json.Unmarshal(b, &next); err != nil {
				return store.Settings{}, rpcErr("bad_request", "invalid settings: %v", err)
			}
			saved, err := c.Settings.Set(next)
			if err != nil {
				return store.Settings{}, err
			}
			c.Bus.Publish("settings", saved)
			c.settingsChanged(cur, saved)
			return saved, nil
		}),
		"probe.run": typed(func(ctx context.Context, p idsParam) (empty, error) {
			ids := p.IDs
			if len(ids) == 0 {
				for _, pr := range c.Store.List() {
					ids = append(ids, pr.ID)
				}
			}
			c.probeMu.Lock()
			if c.probeCancel != nil {
				c.probeCancel()
			}
			// OpenVPN test connections take a few seconds each.
			pctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			c.probeCancel = cancel
			c.probeMu.Unlock()
			c.Bus.Publish("probe", map[string]any{"state": "start", "ids": ids})
			go func() {
				defer cancel()
				c.runProbes(pctx, ids, func(r ProbeResult) { c.Bus.Publish("probe", r) })
				c.Bus.Publish("probe", map[string]any{"state": "done"})
			}()
			return empty{}, nil
		}),
		"logs.get": typed(func(ctx context.Context, _ empty) ([]LogLine, error) {
			return c.Log.Lines(), nil
		}),
		"subscriptions.list": typed(func(ctx context.Context, _ empty) ([]Subscription, error) {
			return c.subs.list(), nil
		}),
		"subscriptions.add": typed(func(ctx context.Context, p struct {
			URL  string `json:"url"`
			Name string `json:"name"`
		}) (map[string]any, error) {
			return c.subs.add(ctx, p.URL, p.Name)
		}),
		"subscriptions.refresh": typed(func(ctx context.Context, p idParam) (map[string]any, error) {
			return c.subs.refresh(ctx, p.ID)
		}),
		"subscriptions.delete": typed(func(ctx context.Context, p struct {
			ID             string `json:"id"`
			DeleteProfiles bool   `json:"deleteProfiles"`
		}) (empty, error) {
			return empty{}, c.subs.remove(p.ID, p.DeleteProfiles)
		}),
	}
}

func fileNameFor(p store.Profile, used map[string]bool) string {
	base := strings.Map(func(r rune) rune {
		if strings.ContainsRune(`<>:"/\|?*`, r) || r < 0x20 {
			return '_'
		}
		return r
	}, p.Name)
	ext := ".conf"
	if p.Protocol == config.ProtoOpenVPN {
		ext = ".ovpn"
	}
	name := base + ext
	for i := 2; used[strings.ToLower(name)]; i++ {
		name = fmt.Sprintf("%s (%d)%s", base, i, ext)
	}
	used[strings.ToLower(name)] = true
	return name
}

// exportZip packs profiles (all when ids is empty) into a zip archive that
// can be imported again (backup / sharing).
func (c *Core) exportZip(ids []string) (map[string]string, error) {
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	used := map[string]bool{}
	n := 0
	list := c.Store.List()
	sort.SliceStable(list, func(i, j int) bool { return list[i].Order < list[j].Order })
	for _, p := range list {
		if len(want) > 0 && !want[p.ID] {
			continue
		}
		sec, err := c.Store.Secret(p.ID)
		if err != nil {
			continue
		}
		text := sec.Text
		if p.Protocol == config.ProtoOpenVPN && sec.Username != "" {
			text = withInlineCredentials(text, sec.Username, sec.Password)
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: fileNameFor(p, used), Method: zip.Deflate, Modified: time.Now()})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(text)); err != nil {
			return nil, err
		}
		n++
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, rpcErr("not_found", "no profiles to export")
	}
	name := fmt.Sprintf("green-ping-backup-%s.zip", time.Now().Format("2006-01-02"))
	if n == 1 && len(ids) == 1 {
		for k := range used {
			name = strings.TrimSuffix(k, filepath.Ext(k)) + ".zip"
		}
	}
	return map[string]string{"name": name, "data": base64.StdEncoding.EncodeToString(buf.Bytes()), "count": fmt.Sprint(n)}, nil
}

// withInlineCredentials replaces a bare auth-user-pass directive with an
// inline block so an exported OpenVPN profile works without prompting.
func withInlineCredentials(text, user, pass string) string {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	out := lines[:0]
	for _, l := range lines {
		if strings.TrimSpace(l) == "auth-user-pass" {
			continue
		}
		out = append(out, l)
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n<auth-user-pass>\n" + user + "\n" + pass + "\n</auth-user-pass>\n"
}
