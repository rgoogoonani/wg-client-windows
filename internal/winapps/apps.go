package winapps

import (
	"sort"
	"strings"
)

// App is a program the user can choose.
type App struct {
	Name string
	// Path is the program, or the game's folder when Folder is set.
	Path    string
	Folder  bool
	Running bool
	// IconPath is the program whose icon to show (empty: Path).
	IconPath string
	// Source is "running", "start" (Start menu), "steam", "epic" or "riot".
	Source string
}

// inside reports whether path is a file somewhere below dir.
func inside(path, dir string) bool {
	return len(path) > len(dir) && strings.EqualFold(path[:len(dir)], dir) && strings.ContainsRune(`\/`, rune(path[len(dir)]))
}

// skip filters out system programs, installers and the app itself.
func skip(path string, self string) bool {
	p := strings.ToLower(path)
	if !strings.HasSuffix(p, ".exe") || (self != "" && strings.EqualFold(path, self)) {
		return true
	}
	base := baseName(p)
	if base == "update.exe" {
		return true // starts and updates another program
	}
	for _, w := range []string{"unins", "uninst", "setup", "install", "crashpad", "crashreport", "helper", "updater"} {
		if strings.Contains(base, w) {
			return true
		}
	}
	return strings.Contains(p, `\windows\system32\`) || strings.Contains(p, `\windows\syswow64\`) ||
		strings.Contains(p, `\windows\systemapps\`) || strings.Contains(p, `\windowsapps\microsoft.`)
}

// merge combines games, running programs and shortcuts, one entry per path.
// Programs inside a game's folder belong to the game.
func merge(games, running, start []App, self string) []App {
	by := map[string]*App{}
	var order []string
	add := func(a App) {
		if !a.Folder && skip(a.Path, self) {
			return
		}
		for i := range games {
			if g := &games[i]; !a.Folder && inside(a.Path, g.Path) {
				if cur := by[strings.ToLower(g.Path)]; cur != nil {
					cur.Running = cur.Running || a.Running
				}
				return
			}
		}
		k := strings.ToLower(a.Path)
		if cur, ok := by[k]; ok {
			cur.Running = cur.Running || a.Running
			if cur.Source == "running" && a.Source == "start" && a.Name != "" {
				cur.Name = a.Name // Start menu names are friendlier
			}
			return
		}
		c := a
		by[k] = &c
		order = append(order, k)
	}
	for _, a := range games {
		add(a)
	}
	for _, a := range running {
		add(a)
	}
	for _, a := range start {
		add(a)
	}
	out := make([]App, 0, len(order))
	for _, k := range order {
		out = append(out, *by[k])
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}
