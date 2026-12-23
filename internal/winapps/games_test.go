package winapps

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, text string, path ...string) string {
	t.Helper()
	p := filepath.Join(path...)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func names(apps []App) string {
	var out []string
	for _, a := range apps {
		out = append(out, a.Name)
	}
	return strings.Join(out, ", ")
}

func TestSteamGames(t *testing.T) {
	steam, other := filepath.Join(t.TempDir(), "Steam"), filepath.Join(t.TempDir(), "Lib [2]")
	esc := func(p string) string { return strings.ReplaceAll(p, `\`, `\\`) }
	write(t, "\"libraryfolders\"\n{\n\t\"0\"\n\t{\n\t\t\"path\"\t\t\""+esc(steam)+"\"\n\t}\n\t\"1\"\n\t{\n\t\t\"path\"\t\t\""+esc(other)+"\"\n\t}\n}\n",
		steam, "steamapps", "libraryfolders.vdf")
	manifest := func(name, dir string) string {
		return "\"AppState\"\n{\n\t\"appid\"\t\t\"730\"\n\t\"name\"\t\t\"" + name + "\"\n\t\"installdir\"\t\t\"" + dir + "\"\n}\n"
	}
	write(t, manifest("Counter-Strike 2", "Counter-Strike Global Offensive"), steam, "steamapps", "appmanifest_730.acf")
	write(t, manifest("Steamworks Common Redistributables", "Steamworks Shared"), steam, "steamapps", "appmanifest_228980.acf")
	write(t, manifest("Removed", "Removed"), steam, "steamapps", "appmanifest_1.acf")
	write(t, manifest(`The \"Best\" Game`, "Best"), other, "steamapps", "appmanifest_2.acf")
	write(t, "small", steam, "steamapps", "common", "Counter-Strike Global Offensive", "tool.exe")
	exe := write(t, "a larger one", steam, "steamapps", "common", "Counter-Strike Global Offensive", "cs2.exe")
	write(t, "the largest of them", steam, "steamapps", "common", "Counter-Strike Global Offensive", "unins000.exe")
	write(t, "", steam, "steamapps", "common", "Steamworks Shared", "x")
	write(t, "", other, "steamapps", "common", "Best", "x")

	got := steamGames(steam)
	if names(got) != `Counter-Strike 2, The "Best" Game` {
		t.Fatalf("%+v", got)
	}
	if g := got[0]; !g.Folder || g.Path != filepath.Dir(exe) || g.IconPath != exe {
		t.Fatalf("%+v", g)
	}
	if steamGames("") != nil || steamGames(t.TempDir()) != nil {
		t.Fatal("games without Steam")
	}
}

func TestEpicAndRiotGames(t *testing.T) {
	pd := t.TempDir()
	rocket, riot := filepath.ToSlash(t.TempDir()), filepath.ToSlash(filepath.Join(t.TempDir(), "VALORANT", "live"))
	exe := write(t, "x", rocket, "bin", "RocketLeague.exe")
	item := func(name, app, main, dir string) string {
		return `{"DisplayName":"` + name + `","AppName":"` + app + `","MainGameAppName":"` + main + `","InstallLocation":"` + dir + `","LaunchExecutable":"bin/RocketLeague.exe"}`
	}
	dir := []string{pd, "Epic", "EpicGamesLauncher", "Data", "Manifests"}
	write(t, item("Rocket League", "Sugar", "Sugar", rocket), append(dir, "A.item")...)
	write(t, item("Add-on", "Extra", "Sugar", rocket), append(dir, "B.item")...)
	write(t, item("Gone", "Gone", "Gone", rocket+"/none"), append(dir, "C.item")...)
	write(t, "not json", append(dir, "D.item")...)
	got := epicGames(pd)
	if names(got) != "Rocket League" || got[0].IconPath != exe || !got[0].Folder {
		t.Fatalf("%+v", got)
	}

	if err := os.MkdirAll(riot, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, "auto_patching_enabled_by_player: true\nproduct_install_full_path: \""+riot+"\"\nshortcut_name: \"VALORANT.lnk\"\n",
		pd, "Riot Games", "Metadata", "valorant.live", "valorant.live.product_settings.yaml")
	write(t, "product_install_full_path: \""+riot+"\"\n",
		pd, "Riot Games", "Metadata", "other.live", "other.live.product_settings.yaml")
	got = riotGames(pd)
	if names(got) != "VALORANT, VALORANT" || got[0].Path != filepath.Clean(riot) {
		t.Fatalf("%+v", got)
	}
}

// Discord's shortcut starts Update.exe, which starts the newest Discord.exe.
func TestShortcutTarget(t *testing.T) {
	dir := t.TempDir()
	update := write(t, "", dir, "Update.exe")
	write(t, "", dir, "app-1.0.9", "Discord.exe")
	want := write(t, "", dir, "app-1.0.10", "Discord.exe")
	write(t, "", dir, "app-1.0.11", "unfinished")
	for args, want := range map[string]string{
		"--processStart Discord.exe":                            want,
		`--processStart "Discord.exe" --process-start-args "x"`: want,
		"--processStart Other.exe":                              "",
		`--processStart ..\evil.exe`:                            "",
		"--uninstall":                                           "",
	} {
		if got := shortcutTarget(Link{Target: update, Args: args}); got != want {
			t.Errorf("%s: %q, want %q", args, got, want)
		}
	}
	if got := shortcutTarget(Link{Target: `C:\a\b.exe`, Args: "--processStart c.exe"}); got != `C:\a\b.exe` {
		t.Errorf("%q", got)
	}
	if !opensRiotGame(Link{Target: `C:\Riot Games\Riot Client\RiotClientServices.exe`, Args: "--launch-product=valorant --launch-patchline=live"}) {
		t.Error("Riot shortcut not recognised")
	}
}
