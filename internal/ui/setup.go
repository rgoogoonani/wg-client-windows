package ui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/app"
)

// UpdateState tells the page how far the installation of an update is.
type UpdateState struct {
	// Phase is "" (nothing going on), "downloading", "starting" (the setup
	// opens; Windows may ask for permission first) or "failed".
	Phase string `json:"phase"`
	Done  int64  `json:"done,omitempty"`
	Total int64  `json:"total,omitempty"`
	// With "failed": an error code, and what exactly went wrong.
	Error  string `json:"error,omitempty"`
	Detail string `json:"detail,omitempty"`
}

func (u *Updates) setState(s UpdateState) {
	u.mu.Lock()
	u.state = s
	u.mu.Unlock()
	u.publish("updateState", s)
}

// install downloads the newest version and starts its setup, in the
// background: the page follows the "updateState" events.
func (u *Updates) install() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.Start == nil || u.Dir == "" {
		return CodedError("unsupported", "only available in the desktop app")
	}
	if u.latest == nil || !u.latest.Newer || u.latest.Asset == "" {
		return CodedError("not_found", "there is no newer version")
	}
	if u.cancel != nil {
		return nil // already on it
	}
	info := *u.latest
	ctx, cancel := context.WithCancel(context.Background())
	u.cancel = cancel
	u.state = UpdateState{Phase: "downloading"}
	go func() {
		defer cancel()
		u.setState(UpdateState{Phase: "downloading"})
		err := u.run(ctx, info)
		u.mu.Lock()
		u.cancel = nil
		u.mu.Unlock()
		var coded *codedError
		switch {
		case ctx.Err() != nil || errors.As(err, &coded) && coded.code == "cancelled":
			u.setState(UpdateState{})
		case coded != nil:
			u.setState(UpdateState{Phase: "failed", Error: coded.code, Detail: err.Error()})
		case err != nil:
			u.setState(UpdateState{Phase: "failed", Error: "update_failed", Detail: err.Error()})
		default:
			u.setState(UpdateState{})
		}
	}()
	return nil
}

// setupTime is how long the setup has to close this program.
var setupTime = time.Minute

func (u *Updates) run(ctx context.Context, info UpdateInfo) error {
	setup, err := u.fetchSetup(ctx, info)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	u.setState(UpdateState{Phase: "starting"})
	// The setup stops the service, which connects again afterwards.
	call := func(params string) {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = u.b.call(cctx, "app.prepareUpdate", json.RawMessage(params))
	}
	call(`{}`)
	if err := u.Start(setup); err != nil {
		call(`{"cancel":true}`)
		return err
	}
	select {
	case <-ctx.Done():
	case <-time.After(setupTime):
	}
	return nil
}

// fetchSetup returns the setup of a release, downloaded and checked against
// the SHA-256 published with it.
func (u *Updates) fetchSetup(ctx context.Context, info UpdateInfo) (string, error) {
	name := path.Base(info.Asset)
	want, err := u.publishedHash(ctx, info.Asset[:len(info.Asset)-len(name)]+"SHA256SUMS.txt", name)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(u.Dir, "setup")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	// The version was checked to be harmless; the server's file name was not.
	file := filepath.Join(dir, "Green-Ping-Client-"+info.Latest+"-setup.exe")
	u.removeSetups(file)
	if got, err := hashFile(file); err == nil && bytes.Equal(got, want) {
		return file, nil // from an earlier try
	}
	part := file + ".part"
	if err := u.download(ctx, info.Asset, part); err != nil {
		return "", err
	}
	got, err := hashFile(part)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(got, want) {
		_ = os.Remove(part)
		return "", CodedError("update_damaged", "the downloaded setup does not match its SHA-256")
	}
	_ = os.Remove(file)
	return file, os.Rename(part, file)
}

// removeSetups deletes downloaded setups except one.
func (u *Updates) removeSetups(keep string) {
	if u.Dir == "" {
		return
	}
	files, _ := filepath.Glob(filepath.Join(u.Dir, "setup", "Green-Ping-Client-*"))
	for _, f := range files {
		if f != keep {
			_ = os.Remove(f)
		}
	}
}

func hashFile(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// publishedHash finds a file's hash in the release's SHA256SUMS.txt.
func (u *Updates) publishedHash(ctx context.Context, url, name string) ([]byte, error) {
	var sums []byte
	err := u.retry(ctx, func() (bool, error) {
		resp, err := get(ctx, u.client, url, "")
		if err != nil {
			return false, err
		}
		defer resp.Body.Close()
		sums, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return false, err
	})
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(string(sums)) {
		f := strings.Fields(line)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			if h, err := hex.DecodeString(f[0]); err == nil && len(h) == sha256.Size {
				return h, nil
			}
		}
	}
	return nil, CodedError("update_damaged", "the release has no SHA-256 for "+name)
}

// How patient downloads are.
var (
	downloadTries = 5
	downloadPause = time.Second // doubles with every failure in a row
	downloadStall = 30 * time.Second
)

const maxSetup = 300 << 20

// retry calls fn until it succeeds or fails downloadTries times in a row
// without getting any further.
func (u *Updates) retry(ctx context.Context, fn func() (progress bool, err error)) error {
	for failures, pause := 0, downloadPause; ; pause *= 2 {
		progress, err := fn()
		if err == nil {
			return nil
		}
		if progress {
			failures, pause = 0, downloadPause
		}
		if failures++; failures >= downloadTries {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pause):
		}
	}
}

// download saves url as file and goes on where a broken connection stopped.
func (u *Updates) download(ctx context.Context, url, file string) error {
	f, err := os.Create(file)
	if err != nil {
		return err
	}
	defer f.Close()
	var done int64
	err = u.retry(ctx, func() (bool, error) {
		before := done
		err := u.downloadFrom(ctx, url, f, &done)
		return done > before, err
	})
	if err != nil {
		return err
	}
	return f.Close()
}

// downloadFrom appends what is missing after *done to f.
func (u *Updates) downloadFrom(ctx context.Context, url string, f *os.File, done *int64) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stall := time.AfterFunc(downloadStall, cancel)
	defer stall.Stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "GreenPingClient/"+app.Version+" (Windows) update")
	if *done > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", *done))
	}
	resp, err := u.files.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusPartialContent && *done > 0:
	case resp.StatusCode == http.StatusOK:
		*done = 0
	default:
		if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
			*done = 0
		}
		return fmt.Errorf("download: %s", resp.Status)
	}
	if err := f.Truncate(*done); err != nil {
		return err
	}
	if _, err := f.Seek(*done, io.SeekStart); err != nil {
		return err
	}
	total := *done + max(resp.ContentLength, 0)
	var shown time.Time
	buf := make([]byte, 64<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			stall.Reset(downloadStall)
			if _, err := f.Write(buf[:n]); err != nil {
				return err
			}
			if *done += int64(n); *done > maxSetup {
				return errors.New("the setup is too large")
			}
			if time.Since(shown) > 200*time.Millisecond {
				shown = time.Now()
				u.setState(UpdateState{Phase: "downloading", Done: *done, Total: total})
			}
		}
		if err == io.EOF {
			u.setState(UpdateState{Phase: "downloading", Done: *done, Total: *done})
			return nil
		}
		if err != nil {
			return err
		}
	}
}
