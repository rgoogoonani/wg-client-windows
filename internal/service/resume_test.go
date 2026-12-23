package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// The service of the new version connects to what the update interrupted.
func TestConnectsAgainAfterUpdate(t *testing.T) {
	srv := startServer(t)
	dir := t.TempDir()
	note := filepath.Join(dir, "resume.json")
	var id string
	connected := func(h *harness) bool {
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if h.core.Manager.Status().State == tunnel.StateConnected {
				return true
			}
		}
		return false
	}
	prepare := func(t *testing.T, h *harness, cancel bool) (will bool) {
		t.Helper()
		h.call(t, "app.prepareUpdate", map[string]any{"cancel": cancel}, &will)
		if _, err := os.Stat(note); (err == nil) != will {
			t.Fatalf("answer %v, note: %v", will, err)
		}
		return will
	}
	t.Run("before", func(t *testing.T) {
		h := newHarnessWith(t, dir, Options{})
		if prepare(t, h, false) {
			t.Fatal("nothing is connected")
		}
		var res ImportResult
		h.call(t, "profiles.import", map[string]any{"text": srv.ClientConfig}, &res)
		id = res.Imported[0].ID
		h.call(t, "tunnel.connect", map[string]any{"id": id}, nil)
		if !connected(h) {
			t.Fatal("not connected")
		}
		if !prepare(t, h, false) || prepare(t, h, true) || !prepare(t, h, false) {
			t.Fatal("wrong answers")
		}
	})
	t.Run("after", func(t *testing.T) {
		h := newHarnessWith(t, dir, Options{})
		if !connected(h) || h.core.Manager.ActiveProfileID() != id {
			t.Fatalf("status %+v", h.core.Manager.Status())
		}
		if _, err := os.Stat(note); err == nil {
			t.Fatal("the note is still there")
		}
	})
	t.Run("next start", func(t *testing.T) {
		h := newHarnessWith(t, dir, Options{})
		if got := h.core.Manager.ActiveProfileID(); got != "" {
			t.Fatalf("connected to %s", got)
		}
	})
	t.Run("old note", func(t *testing.T) {
		b, _ := json.Marshal(resumeNote{ProfileID: id, At: time.Now().Add(-resumeWithin)})
		if err := os.WriteFile(note, b, 0o600); err != nil {
			t.Fatal(err)
		}
		h := newHarnessWith(t, dir, Options{})
		if got := h.core.Manager.ActiveProfileID(); got != "" {
			t.Fatalf("connected to %s", got)
		}
	})
}
