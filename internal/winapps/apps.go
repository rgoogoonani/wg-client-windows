package winapps

import (
	"path/filepath"
	"sort"
	"strings"
)

// App is a program the user can choose.
type App struct {
	Name    string
	Path    string
	Running bool
	// Source is "running" or "start" (Start menu).
	Source string
}

// skip filters out system programs, installers and the app itself.
func skip(path string, self string) bool {
	p := strings.ToLower(path)
	if !strings.HasSuffix(p, ".exe") || (self != "" && strings.EqualFold(path, self)) {
		return true
	}
	base := filepath.Base(p)
	for _, w := range []string{"unins", "uninst", "setup", "install", "crashpad", "crashreport", "helper", "updater"} {
		if strings.Contains(base, w) {
			return true
		}
	}
	return strings.Contains(p, `\windows\system32\`) || strings.Contains(p, `\windows\syswow64\`) ||
		strings.Contains(p, `\windows\systemapps\`) || strings.Contains(p, `\windowsapps\microsoft.`)
}

// merge combines running programs and shortcuts, one entry per path.
func merge(running, start []App, self string) []App {
	by := map[string]*App{}
	var order []string
	add := func(a App) {
		if skip(a.Path, self) {
			return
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
