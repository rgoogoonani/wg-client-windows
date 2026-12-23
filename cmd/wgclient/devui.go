package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/rgoogoonani/wg-client-windows/frontend"
	"github.com/rgoogoonani/wg-client-windows/internal/ipc"
	"github.com/rgoogoonani/wg-client-windows/internal/ui"
)

// runDevUI serves the frontend to a normal browser, connected to a
// development service (--dev-service). It is used for UI work and for
// screenshot tests; the real app uses the Wails window instead.
func runDevUI(dir, addr string) error {
	if !frontend.Built() {
		return fmt.Errorf("the frontend is not built: run npm run build in frontend/")
	}
	sock := DevSocket(dir)
	if runtime.GOOS == "windows" {
		sock = `\\.\pipe\GreenPingClient\dev`
	}
	b := ui.NewBridge(ipc.NewClient(ipc.Dialer(sock)))
	updates := ui.RegisterCommon(b, func() map[string]any { return map[string]any{"dev": true} })
	// WGC_DEV_RELEASES is a server that stands in for GitHub (tools/devreleases).
	if url := os.Getenv("WGC_DEV_RELEASES"); url != "" {
		ui.ReleasesURL, ui.ReleasesPage = url+"/repos/rgoogoonani/wg-client/releases", url+"/rgoogoonani/wg-client/releases"
		updates.Dir = filepath.Join(dir, "updates")
		updates.Start = func(setup string) error {
			fmt.Println("would start", setup)
			return nil
		}
	}
	b.Handle("ui.apps", func(ctx context.Context, _ json.RawMessage) (any, error) { return devApps(), nil })
	notInBrowser := func(ctx context.Context, _ json.RawMessage) (any, error) {
		return nil, ui.CodedError("unsupported", "only available in the desktop app")
	}
	for _, m := range []string{"ui.pickApp", "ui.pickFolder", "ui.saveFile", "ui.openURL", "ui.autostart", "ui.repairService"} {
		b.Handle(m, notInBrowser)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go b.Run(ctx)
	fmt.Printf("development UI on http://%s (service %s)\n", addr, sock)
	return ui.ServeDev(ctx, addr, b, frontend.Dist())
}

// devApps lists running programs (on Linux from /proc) so the app picker
// has something to show; WGC_DEV_SAMPLE_APPS=1 shows typical Windows
// programs instead, for screenshots.
func devApps() []ui.AppInfo {
	if os.Getenv("WGC_DEV_SAMPLE_APPS") == "1" {
		var out []ui.AppInfo
		for _, a := range []struct {
			name, path, kind string
			running          bool
		}{
			{"Discord", `C:\Users\me\AppData\Local\Discord\app-1.0.9200\Discord.exe`, "", true},
			{"Steam", `C:\Program Files (x86)\Steam\steam.exe`, "", true},
			{"Google Chrome", `C:\Program Files\Google\Chrome\Application\chrome.exe`, "", true},
			{"Telegram", `C:\Users\me\AppData\Roaming\Telegram Desktop\Telegram.exe`, "", false},
			{"VALORANT", `C:\Riot Games\VALORANT\live`, "folder", false},
			{"Counter-Strike 2", `C:\Program Files (x86)\Steam\steamapps\common\Counter-Strike Global Offensive`, "folder", false},
		} {
			out = append(out, ui.AppInfo{Name: a.name, Path: a.path, Kind: a.kind, Running: a.running, Source: "sample"})
		}
		return out
	}
	seen := map[string]bool{}
	var out []ui.AppInfo
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		exe, err := os.Readlink(filepath.Join("/proc", e.Name(), "exe"))
		if err != nil || seen[exe] {
			continue
		}
		seen[exe] = true
		out = append(out, ui.AppInfo{Name: strings.TrimSuffix(filepath.Base(exe), ".exe"), Path: exe, Running: true, Source: "running"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
