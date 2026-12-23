package service

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/app"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
)

// An update stops the service and with it the VPN. The app says so before
// (app.prepareUpdate), and the updated service connects again.

// resumeWithin is how long an update may take. Later the note is stale: the
// setup was closed and the computer started again some other day.
const resumeWithin = 10 * time.Minute

type resumeNote struct {
	ProfileID string    `json:"profileId"`
	At        time.Time `json:"at"`
}

func (c *Core) resumePath() string { return filepath.Join(c.opts.DataDir, "resume.json") }

func (c *Core) registerUpdateMethods() {
	c.methods["app.prepareUpdate"] = typed(func(ctx context.Context, p struct {
		Cancel bool `json:"cancel"`
	}) (bool, error) {
		id := c.Manager.ActiveProfileID()
		if p.Cancel || id == "" {
			_ = os.Remove(c.resumePath())
			return false, nil
		}
		b, err := json.Marshal(resumeNote{ProfileID: id, At: time.Now()})
		if err != nil {
			return false, err
		}
		c.Log.Logf("an update of %s %s starts", app.Name, app.Version)
		return true, store.WriteFileAtomic(c.resumePath(), b, 0o600)
	})
}

// startProfile is what to connect to at the start: what an update
// interrupted, or the last profile when the user wants that.
func (c *Core) startProfile() (id, why string) {
	if b, err := os.ReadFile(c.resumePath()); err == nil {
		_ = os.Remove(c.resumePath())
		var n resumeNote
		if json.Unmarshal(b, &n) == nil && time.Since(n.At).Abs() < resumeWithin {
			return n.ProfileID, "connecting again after the update"
		}
	}
	if s := c.Settings.Get(); s.AutoConnect {
		return s.LastProfileID, "auto-connecting to the last used profile"
	}
	return "", ""
}
