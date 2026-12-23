package service

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// qualityCache keeps the last probe result of each profile for smart
// connect and failover.
type qualityCache struct {
	mu      sync.Mutex
	results map[string]ProbeResult
}

func (q *qualityCache) put(r ProbeResult) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.results == nil {
		q.results = map[string]ProbeResult{}
	}
	q.results[r.ID] = r
}

func (q *qualityCache) get(id string) (ProbeResult, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	r, ok := q.results[id]
	return r, ok
}

func (q *qualityCache) forget(id string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	delete(q.results, id)
}

func (q *qualityCache) all() map[string]ProbeResult {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := map[string]ProbeResult{}
	for k, v := range q.results {
		out[k] = v
	}
	return out
}

// How long probe results are trusted by smart connect and failover. A
// failure may have been the network's: it is soon looked at again.
var (
	qualityMaxAge = 10 * time.Minute
	failureMaxAge = 30 * time.Second
)

func trusted(r ProbeResult) bool {
	if r.OK {
		return time.Since(r.At) <= qualityMaxAge
	}
	return time.Since(r.At) <= failureMaxAge
}

// settleTime is how long failover waits for better profiles once a working
// one is found.
var settleTime = 4 * time.Second

// rankProfiles orders the working profiles best first, testing those
// without a recent result. Profiles in skip are left out. When hurry is
// set, the first good result ends the tests soon after.
func (c *Core) rankProfiles(ctx context.Context, skip map[string]bool, hurry bool, testing func(n int)) []ProbeResult {
	var stale, ids []string
	working := false
	for _, p := range c.Store.List() {
		if skip[p.ID] || p.NeedsCredentials {
			continue
		}
		ids = append(ids, p.ID)
		if r, ok := c.quality.get(p.ID); !ok || !trusted(r) {
			stale = append(stale, p.ID)
		} else if r.OK {
			working = true
		}
	}
	if len(stale) > 0 && !(hurry && working) {
		if testing != nil {
			testing(len(stale))
		}
		tctx, cancel := context.WithCancel(ctx)
		c.runProbes(tctx, stale, func(r ProbeResult) {
			c.Bus.Publish("probe", r)
			if hurry && r.OK {
				time.AfterFunc(settleTime, cancel)
			}
		})
		cancel()
	}
	var out []ProbeResult
	for _, id := range ids {
		if r, ok := c.quality.get(id); ok && r.OK && trusted(r) {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return probeBetter(out[i], out[j]) })
	return out
}

// probeBetter ranks probe results: quality score through the tunnel,
// then the request latency; results without a quality measurement (TCP
// connect only, for OpenVPN without test connections) rank after measured
// ones.
func probeBetter(a, b ProbeResult) bool {
	qa, qb := a.Quality != nil && a.Quality.OK, b.Quality != nil && b.Quality.OK
	if qa != qb {
		return qa
	}
	if qa && a.Quality.Score != b.Quality.Score {
		return a.Quality.Score < b.Quality.Score
	}
	return a.LatencyMs < b.LatencyMs
}

// SmartParams are the parameters of tunnel.smartConnect.
type SmartParams struct {
	GameID   string `json:"gameId"`
	RegionID string `json:"regionId"`
}

const (
	jobSmart    = "smart"
	jobFailover = "failover"
)

// smartConnect picks the best profile (for a game when given) and connects,
// unless the user connects or disconnects in the meantime.
func (c *Core) smartConnect(p SmartParams) {
	r := c.auto.begin(jobSmart, 2*time.Minute, func(kind string) {
		if kind == jobSmart {
			c.Bus.Publish("smart", map[string]any{"state": "cancelled"})
		}
	})
	session := c.Manager.Session()
	say := func(m map[string]any) { r.report(func() { c.Bus.Publish("smart", m) }) }
	say(map[string]any{"state": "testing"})
	best := ""
	if p.GameID != "" {
		best = c.bestForGame(r.ctx, p.GameID, p.RegionID, func(gameID, regionID string) {
			say(map[string]any{"state": "testing", "gameId": gameID, "regionId": regionID})
		})
	}
	if best == "" && !errors.Is(r.ctx.Err(), context.Canceled) {
		ranked := c.rankProfiles(r.ctx, nil, false, func(n int) {
			say(map[string]any{"state": "testing", "count": n})
		})
		if len(ranked) > 0 {
			best = ranked[0].ID
		}
	}
	if best == "" {
		r.finish(func() {
			c.Bus.Publish("smart", map[string]any{"state": "failed", "errorCode": "no_working_profile", "error": "no working profile"})
		})
		return
	}
	if !r.report(func() { c.Bus.Publish("smart", map[string]any{"state": "connecting", "profileId": best}) }) {
		return
	}
	err := c.Manager.ConnectIf(session, best)
	r.finish(func() {
		switch {
		case err == nil:
			c.Bus.Publish("smart", map[string]any{"state": "done", "profileId": best})
		case errors.Is(err, tunnel.ErrSuperseded):
			c.Bus.Publish("smart", map[string]any{"state": "cancelled"})
		default:
			c.Bus.Publish("smart", map[string]any{"state": "failed", "errorCode": tunnel.ErrorCode(err), "error": err.Error()})
		}
	})
}

// failoverState remembers the profiles tried since the last good
// connection.
type failoverState struct {
	mu       sync.Mutex
	tried    map[string]bool
	badSince time.Time
	// fruitless counts searches that found nothing; the next one waits.
	fruitless int
	notBefore time.Time
}

// failoverAfter is how long a connection may take or stay lost before
// another profile is tried.
var failoverAfter = 45 * time.Second

// failoverPause returns how long to wait after n searches without a
// result: they test every profile.
func failoverPause(n int) time.Duration {
	return min(time.Duration(n)*time.Minute, 10*time.Minute)
}

// onFailed handles a session that gave up.
func (c *Core) onFailed(session int, profileID string, err error) {
	s := c.Settings.Get()
	if !s.Failover || !s.AutoReconnect || tunnel.ErrorCode(err) == tunnel.CodeCredentialsRequired {
		return
	}
	c.failover(session, profileID, "failed")
}

// failover replaces a profile that does not work with the best one that
// does, unless the user does something else meanwhile.
func (c *Core) failover(session int, from, reason string) {
	if c.auto.busy() || !c.online() {
		return
	}
	r := c.auto.begin(jobFailover, 90*time.Second, nil)
	defer r.finish(nil)
	f := &c.fail
	f.mu.Lock()
	if f.tried == nil {
		f.tried = map[string]bool{}
	}
	f.tried[from] = true
	skip := map[string]bool{}
	for k := range f.tried {
		skip[k] = true
	}
	f.mu.Unlock()
	c.quality.forget(from)
	ranked := c.rankProfiles(r.ctx, skip, true, nil)
	if errors.Is(r.ctx.Err(), context.Canceled) {
		return // the user decided otherwise
	}
	if len(ranked) == 0 {
		c.Log.Logf("failover: no other working profile")
		f.mu.Lock()
		f.tried = nil
		f.fruitless++
		f.notBefore = time.Now().Add(failoverPause(f.fruitless))
		f.mu.Unlock()
		return
	}
	next := ranked[0].ID
	switch err := c.Manager.ConnectIf(session, next); {
	case errors.Is(err, tunnel.ErrSuperseded):
		return
	case err != nil:
		c.Log.Logf("failover connect failed: %v", err)
		return
	}
	c.Log.Logf("failover (%s): switched to another profile", reason)
	c.Bus.Publish("notify", map[string]any{"kind": "failover", "data": map[string]any{"from": from, "to": next}})
}

// failoverWatch switches profiles when a connection does not come up or
// stays lost.
func (c *Core) failoverWatch(stop <-chan struct{}) {
	t := time.NewTicker(failoverAfter / 9)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		session := c.Manager.Session()
		if from := c.fail.due(c.Manager.Status(), time.Now()); from != "" {
			if s := c.Settings.Get(); s.Failover && s.AutoReconnect {
				c.background(func() { c.failover(session, from, "unstable") })
			}
		}
	}
}

// due looks at the connection and returns its profile when it is time to
// try another.
func (f *failoverState) due(st tunnel.Status, now time.Time) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch st.State {
	case tunnel.StateConnected:
		f.tried, f.fruitless, f.notBefore = nil, 0, time.Time{}
		f.badSince = time.Time{}
		return ""
	case tunnel.StateConnecting, tunnel.StateReconnecting:
		if st.Warning == tunnel.CodeNoNetwork {
			f.badSince = time.Time{}
			return ""
		}
		if f.badSince.IsZero() {
			f.badSince = now
		}
	default:
		f.badSince = time.Time{}
		return ""
	}
	if now.Sub(f.badSince) <= failoverAfter || now.Before(f.notBefore) {
		return ""
	}
	f.badSince = time.Time{}
	return st.ProfileID
}
