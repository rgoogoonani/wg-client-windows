//go:build windows

package main

import (
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
	"github.com/wailsapp/wails/v3/pkg/services/notifications"
	"golang.org/x/sys/windows"

	"github.com/rgoogoonani/wg-client-windows/frontend"
	"github.com/rgoogoonani/wg-client-windows/internal/app"
	"github.com/rgoogoonani/wg-client-windows/internal/ipc"
	"github.com/rgoogoonani/wg-client-windows/internal/ui"
	"github.com/rgoogoonani/wg-client-windows/internal/winapps"
)

//go:embed assets
var uiAssets embed.FS

// runUI starts the desktop app.
var runUI = runWindowsUI

func asset(name string) []byte {
	b, _ := uiAssets.ReadFile("assets/" + name)
	return b
}

// desktop is the running desktop app: window, tray and the bridge to the
// service.
type desktop struct {
	app      *application.App
	win      *application.WebviewWindow
	bridge   *ui.Bridge
	notifier *notifications.NotificationService
	tray     *application.SystemTray
	state    trayState
	drawMu   sync.Mutex
	lastView string
}

func runWindowsUI() error {
	if !frontend.Built() {
		return errors.New("this build has no user interface (frontend/dist is empty)")
	}
	d := &desktop{bridge: ui.NewBridge(ipc.NewClient(ipc.Dialer(app.PipeName))), notifier: notifications.New()}
	d.state.lang = "fa"
	hidden := hasArg("/minimized")

	d.app = application.New(application.Options{
		Name:        app.Name,
		Description: "AmneziaWG and OpenVPN client",
		Icon:        asset("app.png"),
		Services: []application.Service{
			application.NewService(&ui.Frontend{B: d.bridge}),
			application.NewService(d.notifier),
		},
		Assets: application.AssetOptions{Handler: application.AssetFileServerFS(frontend.Dist())},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID:               "app.wgclient.desktop",
			OnSecondInstanceLaunch: func(application.SecondInstanceData) { d.show() },
		},
		Windows: application.WindowsOptions{DisableQuitOnLastWindowClosed: true},
	})
	size := fitWindow(workArea())
	d.win = d.app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:             "main",
		Title:            app.Name,
		Width:            size.width,
		Height:           size.height,
		MinWidth:         size.minWidth,
		MinHeight:        size.minHeight,
		Frameless:        true,
		Hidden:           hidden,
		BackgroundColour: application.NewRGB(6, 18, 12),
		InitialPosition:  application.WindowCentered,
		URL:              "/",
		Windows:          application.WindowsWindow{Theme: application.Dark},
	})
	// Closing the window (Alt+F4, taskbar) keeps the app in the tray; the
	// VPN itself always runs in the service.
	d.win.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		e.Cancel()
		d.win.Hide()
	})

	updates := d.registerLocal()
	d.setupTray()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sub, unsub := d.bridge.Subscribe()
	defer unsub()
	go func() {
		for msg := range sub {
			d.app.Event.Emit("svc", string(msg))
		}
	}()
	d.bridge.OnEvent = d.onServiceEvent
	go d.bridge.Run(ctx)
	go updates.Watch(ctx, func(info ui.UpdateInfo) {
		var s struct {
			Notifications bool   `json:"notifications"`
			Mode          string `json:"mode"`
			Gaming        struct {
				QuietNotifications bool `json:"quietNotifications"`
			} `json:"gaming"`
		}
		if d.call("settings.get", nil, &s) != nil || !s.Notifications || s.Mode == "gaming" && s.Gaming.QuietNotifications {
			return
		}
		d.notify(mustJSON(map[string]any{"kind": "update", "data": map[string]string{"version": info.Latest}}))
	})
	return d.app.Run()
}

var (
	user32                   = windows.NewLazySystemDLL("user32.dll")
	procSystemParametersInfo = user32.NewProc("SystemParametersInfoW")
	procGetDpiForSystem      = user32.NewProc("GetDpiForSystem")
)

// workArea is the size of the main screen without the taskbar, in pixels at
// 100% scale; 0 when Windows does not tell.
func workArea() (width, height int) {
	const spiGetWorkArea = 0x30
	var r windows.Rect
	if ok, _, _ := procSystemParametersInfo.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&r)), 0); ok == 0 {
		return 0, 0
	}
	dpi, _, _ := procGetDpiForSystem.Call()
	if dpi == 0 {
		return 0, 0
	}
	return int(r.Right-r.Left) * 96 / int(dpi), int(r.Bottom-r.Top) * 96 / int(dpi)
}

func hasArg(a string) bool {
	for _, x := range os.Args[1:] {
		if strings.EqualFold(x, a) {
			return true
		}
	}
	return false
}

func (d *desktop) show() {
	d.win.Show()
	if d.win.IsMinimised() {
		d.win.UnMinimise()
	}
	d.win.Focus()
}

// call invokes the service through the bridge (tray actions).
func (d *desktop) call(method string, params any, out any) error {
	b, _ := json.Marshal(params)
	if params == nil {
		b = nil
	}
	res := d.bridge.Call(method, string(b))
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(res), &env); err != nil {
		return err
	}
	if env.Error != nil {
		return errors.New(env.Error.Message)
	}
	if out != nil && len(env.Result) > 0 {
		return json.Unmarshal(env.Result, out)
	}
	return nil
}

func (d *desktop) onServiceEvent(typ string, data json.RawMessage) {
	switch typ {
	case "service":
		d.state.apply(typ, data)
		if d.state.serviceUp {
			go d.refreshTrayData()
		}
		d.redraw()
	case "status", "settings":
		if d.state.apply(typ, data) {
			d.redraw()
		}
	case "profiles":
		go d.refreshTrayData()
	case "notify":
		d.notify(data)
	}
}

// refreshTrayData loads what the tray menu lists.
func (d *desktop) refreshTrayData() {
	var settings struct {
		Language string `json:"language"`
	}
	if d.call("settings.get", nil, &settings) == nil && settings.Language != "" {
		d.state.apply("settings", mustJSON(settings))
	}
	var status json.RawMessage
	if d.call("status.get", nil, &status) == nil {
		d.state.apply("status", status)
	}
	var profiles []trayProfile
	if d.call("profiles.list", nil, &profiles) == nil {
		d.state.setProfiles(profiles)
	}
	d.redraw()
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func (d *desktop) setupTray() {
	d.tray = d.app.SystemTray.New()
	d.tray.SetIcon(asset("tray-err.ico"))
	d.tray.OnClick(d.show)
	d.redraw()
}

// redraw rebuilds the tray icon, tooltip and menu when the view changed.
func (d *desktop) redraw() {
	if d.tray == nil {
		return
	}
	v := d.state.view()
	key := string(mustJSON(v))
	d.drawMu.Lock()
	defer d.drawMu.Unlock()
	if key == d.lastView {
		return
	}
	d.lastView = key
	d.tray.SetIcon(asset("tray-" + v.Icon + ".ico"))
	d.tray.SetTooltip(v.Tooltip)

	m := d.app.Menu.New()
	m.Add(v.Status).SetEnabled(false)
	m.AddSeparator()
	if v.Active {
		m.Add(v.Labels["disconnect"]).OnClick(func(*application.Context) { go d.call("tunnel.disconnect", nil, nil) })
	} else {
		if v.Blocked {
			m.Add(v.Labels["unblock"]).OnClick(func(*application.Context) { go d.call("tunnel.disconnect", nil, nil) })
		}
		m.Add(v.Labels["connect"]).OnClick(func(*application.Context) { go d.connectLast() })
		m.Add(v.Labels["smart"]).OnClick(func(*application.Context) { go d.call("tunnel.smartConnect", map[string]any{}, nil) })
	}
	if len(v.Configs) > 0 {
		sub := m.AddSubmenu(v.Labels["configs"])
		for i, p := range v.Configs {
			if i == 30 {
				break // the full list is in the window
			}
			id := p.ID
			sub.AddCheckbox(p.Name, id == v.Current && v.Active).OnClick(func(*application.Context) {
				go d.call("tunnel.connect", map[string]string{"id": id}, nil)
			})
		}
	}
	m.AddSeparator()
	m.Add(v.Labels["open"]).OnClick(func(*application.Context) { d.show() })
	m.Add(v.Labels["quit"]).OnClick(func(*application.Context) { d.app.Quit() })
	d.tray.SetMenu(m)
}

func (d *desktop) connectLast() {
	var s struct {
		LastProfileID string `json:"lastProfileId"`
	}
	_ = d.call("settings.get", nil, &s)
	id := s.LastProfileID
	if id == "" {
		d.state.mu.Lock()
		if len(d.state.profiles) > 0 {
			id = d.state.profiles[0].ID
		}
		d.state.mu.Unlock()
	}
	if id == "" {
		d.show()
		return
	}
	if err := d.call("tunnel.connect", map[string]string{"id": id}, nil); err != nil {
		d.show() // for example a login is needed: the window asks
	}
}

// notify shows a desktop notification while the window is not in front
// (the window shows its own messages).
func (d *desktop) notify(data json.RawMessage) {
	if d.win.IsVisible() && d.win.IsFocused() {
		return
	}
	title, body := d.state.notification(data, func(id string) string {
		d.state.mu.Lock()
		defer d.state.mu.Unlock()
		for _, p := range d.state.profiles {
			if p.ID == id {
				return p.Name
			}
		}
		return ""
	})
	if body == "" {
		return
	}
	_ = d.notifier.SendNotification(notifications.NotificationOptions{
		ID:    "wgc-" + time.Now().Format("150405.000"),
		Title: title,
		Body:  body,
	})
}

// registerLocal adds the ui.* methods answered by the app process.
func (d *desktop) registerLocal() *ui.Updates {
	b := d.bridge
	updates := ui.RegisterCommon(b, func() map[string]any { return map[string]any{"desktop": true} })
	if dir, err := os.UserCacheDir(); err == nil {
		updates.Dir = filepath.Join(dir, app.Name)
	}
	updates.Start = startSetup
	b.Handle("ui.apps", func(ctx context.Context, _ json.RawMessage) (any, error) {
		apps := winapps.List()
		out := make([]ui.AppInfo, 0, len(apps))
		for i, a := range apps {
			info := ui.AppInfo{Name: a.Name, Path: a.Path, Running: a.Running, Source: a.Source}
			icon := a.Path
			if a.Folder {
				info.Kind = "folder"
				icon = a.IconPath
			}
			if i < 300 && icon != "" {
				info.Icon = iconURL(icon)
			}
			out = append(out, info)
		}
		return out, nil
	})
	b.Handle("ui.pickApp", func(ctx context.Context, _ json.RawMessage) (any, error) {
		path, err := d.app.Dialog.OpenFile().AttachToWindow(d.win).
			AddFilter("Programs (*.exe)", "*.exe").
			PromptForSingleSelection()
		if err != nil || path == "" {
			return nil, nil
		}
		return ui.AppInfo{Name: winapps.DisplayName(path), Path: path, Icon: iconURL(path), Source: "picked"}, nil
	})
	b.Handle("ui.pickFolder", func(ctx context.Context, _ json.RawMessage) (any, error) {
		path, err := d.app.Dialog.OpenFile().AttachToWindow(d.win).
			CanChooseDirectories(true).CanChooseFiles(false).
			PromptForSingleSelection()
		if err != nil || path == "" {
			return nil, nil
		}
		return ui.AppInfo{Name: baseName(path), Path: path, Source: "picked"}, nil
	})
	b.Handle("ui.saveFile", func(ctx context.Context, params json.RawMessage) (any, error) {
		var p struct {
			Name string `json:"name"`
			Data []byte `json:"data"` // base64
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, ui.CodedError("bad_request", "invalid parameters")
		}
		dlg := d.app.Dialog.SaveFile().AttachToWindow(d.win).SetFilename(p.Name)
		if ext := filepath.Ext(p.Name); ext != "" {
			dlg.AddFilter("*"+ext, "*"+ext)
		}
		path, err := dlg.PromptForSingleSelection()
		if err != nil || path == "" {
			return false, nil
		}
		path = ui.WithExtension(path, filepath.Ext(p.Name))
		if err := os.WriteFile(path, p.Data, 0o600); err != nil {
			return nil, ui.CodedError("save_failed", err.Error())
		}
		return true, nil
	})
	b.Handle("ui.openURL", func(ctx context.Context, params json.RawMessage) (any, error) {
		var p struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(params, &p); err != nil || !strings.HasPrefix(p.URL, "https://") {
			return nil, ui.CodedError("bad_request", "only https links can be opened")
		}
		return nil, d.app.Browser.OpenURL(p.URL)
	})
	b.Handle("ui.autostart", func(ctx context.Context, params json.RawMessage) (any, error) {
		var p struct {
			Enabled *bool `json:"enabled"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		if p.Enabled != nil {
			var err error
			if *p.Enabled {
				err = d.app.Autostart.EnableWithOptions(application.AutostartOptions{Identifier: "GreenPingClient", Arguments: []string{"/minimized"}})
			} else {
				err = d.app.Autostart.Disable()
			}
			if err != nil {
				return nil, err
			}
		}
		return d.app.Autostart.IsEnabled()
	})
	b.Handle("ui.repairService", func(ctx context.Context, _ json.RawMessage) (any, error) {
		// Reinstalls and starts the service; Windows asks for permission.
		exe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		verb, _ := windows.UTF16PtrFromString("runas")
		file, _ := windows.UTF16PtrFromString(exe)
		args, _ := windows.UTF16PtrFromString("/installservice")
		if err := windows.ShellExecute(0, verb, file, args, nil, windows.SW_HIDE); err != nil {
			return nil, ui.CodedError("cancelled", err.Error())
		}
		return nil, nil
	})
	b.Handle("ui.quit", func(ctx context.Context, _ json.RawMessage) (any, error) {
		go d.app.Quit()
		return nil, nil
	})
	return updates
}

// startSetup runs a downloaded setup (packaging/windows/installer.nsi) in its
// update mode: it asks nothing, closes this program and opens it again.
func startSetup(setup string) error {
	verb, _ := windows.UTF16PtrFromString("open")
	file, err := windows.UTF16PtrFromString(setup)
	if err != nil {
		return err
	}
	args, _ := windows.UTF16PtrFromString("/UPDATE")
	err = windows.ShellExecute(0, verb, file, args, nil, windows.SW_SHOWNORMAL)
	if errors.Is(err, windows.ERROR_CANCELLED) {
		return ui.CodedError("cancelled", err.Error()) // Windows' permission question
	}
	return err
}

func baseName(p string) string {
	p = strings.TrimRight(p, `\/`)
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func iconURL(path string) string {
	png, err := winapps.IconPNG(path)
	if err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
}
