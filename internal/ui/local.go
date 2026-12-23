package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/app"
)

// AppInfo is a program the user can pick for per-app routing.
type AppInfo struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Kind    string `json:"kind,omitempty"` // "folder" for games; else a program
	Icon    string `json:"icon,omitempty"` // data: URL (PNG)
	Running bool   `json:"running"`
	// Source is "running", "start" (Start menu), "steam", "epic" or "riot".
	Source string `json:"source"`
}

// WithExtension completes a file name chosen in the save dialog: Windows
// hides known extensions there and leaves them out of the result. A file
// that exists is not replaced then, as the dialog asked about another name.
func WithExtension(path, ext string) string {
	if ext == "" || strings.EqualFold(filepath.Ext(path), ext) {
		return path
	}
	out := path + ext
	for i := 2; ; i++ {
		if _, err := os.Stat(out); err != nil {
			return out
		}
		out = fmt.Sprintf("%s (%d)%s", path, i, ext)
	}
}

// RegisterCommon adds the platform independent ui.* methods.
func RegisterCommon(b *Bridge, extras func() map[string]any) *Updates {
	u := &Updates{b: b, client: &http.Client{Timeout: 20 * time.Second}, files: &http.Client{}}
	b.Handle("ui.info", func(ctx context.Context, _ json.RawMessage) (any, error) {
		info := map[string]any{"name": app.Name, "version": app.Version, "serviceUp": b.ServiceUp()}
		if extras != nil {
			for k, v := range extras() {
				info[k] = v
			}
		}
		return info, nil
	})
	b.Handle("ui.hello", func(ctx context.Context, _ json.RawMessage) (any, error) {
		// A (re)loaded page asks for the current service state.
		b.Publish(serviceEvent(b.ServiceUp()))
		return nil, nil
	})
	u.register()
	return u
}
