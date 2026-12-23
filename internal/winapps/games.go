package winapps

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Games from Steam, Epic Games and Riot have no usable Start menu shortcut
// (it opens the shop's own program), so they are read from the files these
// launchers keep. A game is offered as its folder: that covers its launcher,
// anti-cheat and the game itself, wherever inside the folder they are.

var (
	vdfPath     = regexp.MustCompile(`(?m)^\s*"path"\s+"((?:[^"\\]|\\.)*)"`)
	acfName     = regexp.MustCompile(`(?m)^\s*"name"\s+"((?:[^"\\]|\\.)*)"`)
	acfDir      = regexp.MustCompile(`(?m)^\s*"installdir"\s+"((?:[^"\\]|\\.)*)"`)
	riotPath    = regexp.MustCompile(`(?m)^\s*product_install_full_path:\s*"?([^"\r\n]+)"?`)
	riotName    = regexp.MustCompile(`(?m)^\s*shortcut_name:\s*"?([^"\r\n]+?)(?:\.lnk)?"?\s*$`)
	vdfUnescape = strings.NewReplacer(`\\`, `\`, `\"`, `"`)
)

func readSmall(path string) string {
	if fi, err := os.Stat(path); err != nil || fi.Size() > 4<<20 {
		return ""
	}
	b, _ := os.ReadFile(path)
	return string(b)
}

func match(re *regexp.Regexp, text string) string {
	if m := re.FindStringSubmatch(text); m != nil {
		return vdfUnescape.Replace(m[1])
	}
	return ""
}

func isDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

func game(name, dir, exe, source string) App {
	if exe == "" || !isFile(exe) {
		exe = mainExe(dir)
	}
	return App{Name: name, Path: filepath.Clean(dir), Folder: true, IconPath: exe, Source: source}
}

func isFile(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

// mainExe picks the largest program directly inside dir, for its icon.
func mainExe(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	best, size := "", int64(0)
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if e.IsDir() || skip(p, "") {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.Size() > size {
			best, size = p, fi.Size()
		}
	}
	return best
}

// steamGames lists the installed games of all Steam libraries.
func steamGames(steamDir string) []App {
	if steamDir == "" {
		return nil
	}
	libs := []string{steamDir}
	for _, m := range vdfPath.FindAllStringSubmatch(readSmall(filepath.Join(steamDir, "steamapps", "libraryfolders.vdf")), -1) {
		libs = append(libs, vdfUnescape.Replace(m[1]))
	}
	var out []App
	seen := map[string]bool{}
	for _, lib := range libs {
		manifests, _ := filepath.Glob(filepath.Join(globEscape(lib), "steamapps", "appmanifest_*.acf"))
		for _, f := range manifests {
			text := readSmall(f)
			name, dir := match(acfName, text), match(acfDir, text)
			if name == "" || dir == "" || strings.HasPrefix(name, "Steamworks ") {
				continue
			}
			full := filepath.Join(lib, "steamapps", "common", dir)
			if k := strings.ToLower(full); seen[k] || !isDir(full) {
				continue
			} else {
				seen[k] = true
			}
			out = append(out, game(name, full, "", "steam"))
		}
	}
	return out
}

// globEscape keeps a folder name from being read as a pattern. Windows has
// no escape character, but only '[' can appear in a Windows path.
func globEscape(dir string) string { return strings.ReplaceAll(dir, "[", "?") }

// epicGames lists what the Epic Games launcher installed.
func epicGames(programData string) []App {
	files, _ := filepath.Glob(filepath.Join(globEscape(programData), "Epic", "EpicGamesLauncher", "Data", "Manifests", "*.item"))
	var out []App
	seen := map[string]bool{}
	for _, f := range files {
		var m struct {
			DisplayName      string
			InstallLocation  string
			LaunchExecutable string
			MainGameAppName  string
			AppName          string
		}
		if json.Unmarshal([]byte(readSmall(f)), &m) != nil || m.DisplayName == "" || m.InstallLocation == "" {
			continue
		}
		k := strings.ToLower(filepath.Clean(m.InstallLocation))
		addOn := m.MainGameAppName != "" && m.MainGameAppName != m.AppName
		if addOn || seen[k] || !isDir(m.InstallLocation) {
			continue
		}
		seen[k] = true
		out = append(out, game(m.DisplayName, m.InstallLocation, filepath.Join(m.InstallLocation, m.LaunchExecutable), "epic"))
	}
	return out
}

// riotGames lists VALORANT, League of Legends and so on.
func riotGames(programData string) []App {
	files, _ := filepath.Glob(filepath.Join(globEscape(programData), "Riot Games", "Metadata", "*", "*.product_settings.yaml"))
	var out []App
	for _, f := range files {
		text := readSmall(f)
		dir := strings.TrimSpace(match(riotPath, text))
		if dir == "" || !isDir(dir) {
			continue
		}
		name := match(riotName, text)
		if name == "" {
			name = filepath.Base(dir)
			if strings.EqualFold(name, "live") {
				name = filepath.Base(filepath.Dir(dir))
			}
		}
		out = append(out, game(name, dir, "", "riot"))
	}
	return out
}

// shortcutTarget is the program a shortcut really starts: programs that
// update themselves (Discord, Slack) start through "Update.exe".
func shortcutTarget(l Link) string {
	if !strings.EqualFold(baseName(l.Target), "update.exe") {
		return l.Target
	}
	i := strings.Index(strings.ToLower(l.Args), "--processstart")
	if i < 0 {
		return ""
	}
	exe := strings.TrimLeft(l.Args[i+len("--processstart"):], " =")
	if strings.HasPrefix(exe, `"`) {
		exe, _, _ = strings.Cut(exe[1:], `"`)
	} else {
		exe, _, _ = strings.Cut(exe, " ")
	}
	if exe == "" || baseName(exe) != exe {
		return ""
	}
	dir := l.Target[:len(l.Target)-len(baseName(l.Target))]
	entries, _ := os.ReadDir(dir)
	best, version := "", []int(nil)
	for _, e := range entries {
		v, ok := strings.CutPrefix(strings.ToLower(e.Name()), "app-")
		if !ok || !e.IsDir() {
			continue
		}
		p := filepath.Join(dir, e.Name(), exe)
		if n := numbers(v); isFile(p) && (best == "" || newer(n, version)) {
			best, version = p, n
		}
	}
	return best
}

// opensRiotGame recognises shortcuts that only open Riot's own client.
func opensRiotGame(l Link) bool {
	return strings.EqualFold(baseName(l.Target), "RiotClientServices.exe") && strings.Contains(l.Args, "--launch-product")
}

func baseName(p string) string { return p[strings.LastIndexAny(p, `\/`)+1:] }

func numbers(v string) []int {
	var out []int
	for _, p := range strings.Split(v, ".") {
		n, _ := strconv.Atoi(p)
		out = append(out, n)
	}
	return out
}

func newer(a, b []int) bool {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return len(a) > len(b)
}
