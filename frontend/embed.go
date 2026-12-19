// Package frontend embeds the built web UI (npm run build writes dist/).
package frontend

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// Dist returns the built frontend files.
func Dist() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err)
	}
	return sub
}

// Built reports whether dist holds a real build (not just the placeholder).
func Built() bool {
	_, err := fs.Stat(Dist(), "index.html")
	return err == nil
}
