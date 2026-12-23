package service

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/rgoogoonani/wg-client-windows/internal/split"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
)

// IranListURL is the shared list of Iranian IP ranges (published with the
// game list in the public repository).
var IranListURL = "https://raw.githubusercontent.com/rgoogoonani/wg-client/HEAD/iran-ips.txt"

func (c *Core) iranCachePath() string { return filepath.Join(c.opts.DataDir, "cache", "iran-ips.txt") }

// loadIranList installs the cached list, if any.
func (c *Core) loadIranList() {
	if b, err := os.ReadFile(c.iranCachePath()); err == nil {
		if n, err := split.SetIran(b); err == nil {
			c.Log.Logf("using downloaded Iran IP list (%d ranges)", n)
		}
	}
}

// refreshIranList downloads the shared list and caches it.
func (c *Core) refreshIranList(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, IranListURL, nil)
	if err != nil {
		return err
	}
	resp, err := c.opts.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Iran IP list download: %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if _, err := split.SetIran(b); err != nil {
		return err
	}
	_ = os.MkdirAll(filepath.Dir(c.iranCachePath()), 0o755)
	return store.WriteFileAtomic(c.iranCachePath(), b, 0o644)
}
