package service

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/split"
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
	client := c.opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, IranListURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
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
	return WriteFile(c.iranCachePath(), b)
}

// WriteFile writes atomically.
func WriteFile(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
