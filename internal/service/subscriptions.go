package service

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/app"
	"github.com/rgoogoonani/wg-client-windows/internal/importer"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
)

// Subscription is a link that returns a set of configs and is refreshed
// automatically.
type Subscription struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	URL         string    `json:"url"`
	LastUpdate  time.Time `json:"lastUpdate,omitempty"`
	LastError   string    `json:"lastError,omitempty"`
	Count       int       `json:"count"`
	AutoRefresh bool      `json:"autoRefresh"`
}

// SubscriptionRefreshInterval is how often subscriptions are refreshed.
var SubscriptionRefreshInterval = 12 * time.Hour

const maxSubscriptionBody = 8 << 20

type subscriptionUpdater struct {
	c      *Core
	path   string
	mu     sync.Mutex
	subs   []Subscription
	stopCh chan struct{}
	client *http.Client
}

func newSubscriptionUpdater(c *Core) *subscriptionUpdater {
	u := &subscriptionUpdater{
		c:      c,
		path:   filepath.Join(c.opts.DataDir, "subscriptions.json"),
		client: c.opts.HTTPClient,
	}
	if b, err := os.ReadFile(u.path); err == nil {
		_ = json.Unmarshal(b, &u.subs)
	}
	return u
}

func (u *subscriptionUpdater) saveLocked() error {
	b, err := json.MarshalIndent(u.subs, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteFileAtomic(u.path, b, 0o600)
}

func (u *subscriptionUpdater) list() []Subscription {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := append([]Subscription{}, u.subs...)
	return out
}

func (u *subscriptionUpdater) start() {
	u.stopCh = make(chan struct{})
	stop := u.stopCh
	go func() {
		// First pass shortly after start, then periodically.
		timer := time.NewTimer(2 * time.Minute)
		defer timer.Stop()
		for {
			select {
			case <-stop:
				return
			case <-timer.C:
				if u.c.backgroundPaused() {
					timer.Reset(5 * time.Minute)
					continue
				}
				for _, s := range u.list() {
					if s.AutoRefresh && time.Since(s.LastUpdate) > SubscriptionRefreshInterval {
						ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
						if _, err := u.refresh(ctx, s.ID); err != nil {
							u.c.Log.Logf("refreshing subscription %q failed: %v", s.Name, err)
						}
						cancel()
					}
				}
				timer.Reset(30 * time.Minute)
			}
		}
	}()
}

func (u *subscriptionUpdater) stop() {
	if u.stopCh != nil {
		close(u.stopCh)
		u.stopCh = nil
	}
}

func validateSubscriptionURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	pu, err := url.Parse(raw)
	if err != nil || (pu.Scheme != "https" && pu.Scheme != "http") || pu.Host == "" {
		return nil, rpcErr("bad_url", "the link must start with https://")
	}
	return pu, nil
}

func (u *subscriptionUpdater) fetch(ctx context.Context, link string) (importer.Result, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return importer.Result{}, err
	}
	req.Header.Set("User-Agent", "GreenPingClient/"+app.Version+" (Windows)")
	resp, err := u.client.Do(req)
	if err != nil {
		return importer.Result{}, rpcErr("fetch_failed", "cannot download the subscription: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return importer.Result{}, rpcErr("fetch_failed", "the subscription server answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSubscriptionBody+1))
	if err != nil {
		return importer.Result{}, rpcErr("fetch_failed", "download interrupted: %v", err)
	}
	if len(body) > maxSubscriptionBody {
		return importer.Result{}, rpcErr("too_large", "the subscription is too large")
	}
	return ParseSubscriptionBody(body), nil
}

// ParseSubscriptionBody understands zip archives, plain or base64 encoded
// lists of vpn:// keys and single configs.
func ParseSubscriptionBody(body []byte) importer.Result {
	if len(body) >= 4 && string(body[:4]) == "PK\x03\x04" {
		return importer.Import([]importer.File{{Path: "subscription.zip", Data: body}})
	}
	text := strings.TrimSpace(string(body))
	if !strings.Contains(text, "://") && !strings.Contains(text, "[Interface]") {
		compact := strings.Join(strings.Fields(text), "")
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if dec, err := enc.DecodeString(compact); err == nil && len(dec) > 0 {
				text = string(dec)
				break
			}
		}
	}
	res := importer.Text(text)
	for i := range res.Items {
		res.Items[i].Source = "subscription"
	}
	return res
}

func newSubID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (u *subscriptionUpdater) add(ctx context.Context, link, name string) (map[string]any, error) {
	pu, err := validateSubscriptionURL(link)
	if err != nil {
		return nil, err
	}
	res, err := u.fetch(ctx, pu.String())
	if err != nil {
		return nil, err
	}
	if len(res.Items) == 0 {
		return nil, rpcErr("empty", "the link did not contain any supported config")
	}
	if strings.TrimSpace(name) == "" {
		name = pu.Host
	}
	sub := Subscription{ID: newSubID(), Name: importer.SanitizeName(name), URL: pu.String(), AutoRefresh: true}
	added := u.apply(&sub, res)
	u.mu.Lock()
	u.subs = append(u.subs, sub)
	err = u.saveLocked()
	u.mu.Unlock()
	if err != nil {
		return nil, err
	}
	u.c.Bus.Publish("profiles", nil)
	return map[string]any{"subscription": sub, "added": added}, nil
}

// apply synchronises profiles of a subscription with a fresh result:
// identical configs are kept, one that comes with new content under its old
// name is updated (keeping usage, star and data limit), new ones are added
// and vanished ones removed.
func (u *subscriptionUpdater) apply(sub *Subscription, res importer.Result) int {
	existing := map[string]string{}  // config text -> profile id
	delivered := map[string]string{} // name in the subscription -> profile id
	for _, p := range u.c.Store.List() {
		if p.SubscriptionID != sub.ID {
			continue
		}
		if sec, err := u.c.Store.Secret(p.ID); err == nil {
			existing[sec.Text] = p.ID
			name := p.SubscriptionItem
			if name == "" {
				name = p.Name
			}
			delivered[name] = p.ID
		}
	}
	keep := map[string]bool{}
	for _, it := range res.Items {
		if id, ok := existing[it.Parsed.Text]; ok {
			keep[id] = true
		}
	}
	added := 0
	for _, it := range res.Items {
		if _, ok := existing[it.Parsed.Text]; ok {
			continue
		}
		if id, ok := delivered[it.Name]; ok && !keep[id] {
			if _, err := u.c.Store.UpdateConfig(id, it.Parsed, true); err == nil {
				keep[id] = true
				u.c.profileChanged(id, "the subscription renewed the config")
				continue
			}
		}
		p, err := u.c.Store.AddWith(it.Name, it.Parsed, func(p *store.Profile) {
			p.SubscriptionID, p.SubscriptionItem = sub.ID, it.Name
			p.Group = sub.Name
		})
		if err == nil {
			keep[p.ID] = true
			added++
		}
	}
	active := u.c.Manager.ActiveProfileID()
	for _, id := range existing {
		if !keep[id] && id != active {
			_ = u.c.Store.Delete(id)
			_ = u.c.Stats.Delete(id)
		}
	}
	sub.Count = len(keep)
	sub.LastUpdate = time.Now().UTC()
	sub.LastError = ""
	return added
}

// find returns a copy of a subscription, or nil.
func (u *subscriptionUpdater) find(id string) *Subscription {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, s := range u.subs {
		if s.ID == id {
			return &s
		}
	}
	return nil
}

func (u *subscriptionUpdater) refresh(ctx context.Context, id string) (map[string]any, error) {
	sub := u.find(id)
	if sub == nil {
		return nil, store.ErrNotFound
	}
	res, err := u.fetch(ctx, sub.URL)
	if u.find(id) == nil { // deleted meanwhile
		return nil, store.ErrNotFound
	}
	if err == nil && len(res.Items) == 0 {
		err = rpcErr("empty", "the link did not contain any supported config")
	}
	added := 0
	if err != nil {
		sub.LastError = err.Error()
	} else {
		added = u.apply(sub, res)
	}
	u.mu.Lock()
	for i := range u.subs {
		if u.subs[i].ID == id {
			u.subs[i] = *sub
		}
	}
	saveErr := u.saveLocked()
	u.mu.Unlock()
	u.c.Bus.Publish("profiles", nil)
	if err != nil {
		return nil, err
	}
	if saveErr != nil {
		return nil, saveErr
	}
	return map[string]any{"subscription": *sub, "added": added}, nil
}

func (u *subscriptionUpdater) remove(id string, deleteProfiles bool) error {
	u.mu.Lock()
	idx := -1
	for i := range u.subs {
		if u.subs[i].ID == id {
			idx = i
		}
	}
	if idx < 0 {
		u.mu.Unlock()
		return store.ErrNotFound
	}
	u.subs = append(u.subs[:idx], u.subs[idx+1:]...)
	err := u.saveLocked()
	u.mu.Unlock()
	for _, p := range u.c.Store.List() {
		if p.SubscriptionID != id {
			continue
		}
		if deleteProfiles && p.ID != u.c.Manager.ActiveProfileID() {
			_ = u.c.Store.Delete(p.ID)
			_ = u.c.Stats.Delete(p.ID)
		} else {
			_, _ = u.c.Store.Update(p.ID, func(pp *store.Profile) error { pp.SubscriptionID = ""; return nil })
		}
	}
	u.c.Bus.Publish("profiles", nil)
	if err != nil {
		return fmt.Errorf("saving subscriptions: %w", err)
	}
	return nil
}
