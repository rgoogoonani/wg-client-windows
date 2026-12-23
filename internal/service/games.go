package service

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel/awg"
)

// DirectID marks results measured without VPN.
const DirectID = "direct"

// gameState holds the catalog and the latest test results.
type gameState struct {
	catalog *gameping.Catalog
	// job is the running game or region test.
	job job

	mu sync.Mutex
	// last ranking per "game/region".
	last map[string]GameRanking
}

func (g *gameState) ranking(gameID, regionID string) (GameRanking, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	rk, ok := g.last[gameID+"/"+regionID]
	return rk, ok
}

func (g *gameState) keep(rk GameRanking) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.last[rk.GameID+"/"+rk.RegionID] = rk
}

// GameEntry is one line of a ranking.
type GameEntry struct {
	ProfileID string          `json:"profileId"`
	Result    gameping.Result `json:"result"`
	// ErrorCode explains a profile that could not be tested
	// (connect_required for OpenVPN, no_handshake, ...).
	ErrorCode string `json:"errorCode,omitempty"`
}

// GameRanking is the outcome of games.test.
type GameRanking struct {
	GameID   string      `json:"gameId"`
	RegionID string      `json:"regionId"`
	At       time.Time   `json:"at"`
	Entries  []GameEntry `json:"entries"`
}

func newGameState(dataDir string, client *http.Client) *gameState {
	return &gameState{
		catalog: gameping.NewCatalog(filepath.Join(dataDir, "cache"), "windows", client),
		last:    map[string]GameRanking{},
	}
}

// errConnectFirst is returned for profiles that can only be measured while
// connected (OpenVPN, when test connections are not available).
var errConnectFirst = rpcErr("connect_required", "connect to this profile first to test it")

// liveProber returns a prober through the active connection when it is
// the given profile's.
func (c *Core) liveProber(id string) gameping.Prober {
	if conn, active := c.Manager.ActiveConn(); conn != nil && active == id && c.Manager.Status().State == tunnel.StateConnected {
		return gameping.ProberFor(conn)
	}
	return nil
}

// profileProber returns a prober through the given profile: the live
// connection when it is the active one, otherwise a temporary user space
// tunnel (AmneziaWG / WireGuard) or OpenVPN test connection. release must
// be called when done.
func (c *Core) profileProber(ctx context.Context, id string) (p gameping.Prober, release func(), err error) {
	if p := c.liveProber(id); p != nil {
		return p, func() {}, nil
	}
	parsed, err := c.parsedProfile(id)
	if err != nil {
		return nil, nil, err
	}
	if parsed.WG == nil {
		conn, release, err := c.startOVPNProbe(ctx, id, parsed)
		if err != nil {
			return nil, nil, err
		}
		pr := gameping.ProberFor(conn)
		if pr == nil {
			release()
			return nil, nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "the test connection has no address")
		}
		return pr, release, nil
	}
	t, err := awg.NewNetTunnel(ctx, parsed.WG, awg.NetTunnelOptions{AfterUp: ProbeAfterUp})
	if err != nil {
		return nil, nil, err
	}
	if err := warmUp(ctx, t); err != nil {
		t.Close()
		return nil, nil, err
	}
	return gameping.NetstackProber{Net: t.Net()}, func() { t.Close() }, nil
}

// warmUp triggers and waits for the handshake so the first sample does not
// include it.
func warmUp(ctx context.Context, t *awg.NetTunnel) error {
	deadline := time.Now().Add(8 * time.Second)
	p := gameping.NetstackProber{Net: t.Net()}
	for time.Now().Before(deadline) && ctx.Err() == nil {
		if !t.Snapshot().LastHandshake.IsZero() {
			return nil
		}
		// Any packet starts the handshake.
		_, _ = p.Ping(ctx, netip.MustParseAddr("1.1.1.1"), 250*time.Millisecond)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return tunnel.Errorf(tunnel.CodeNoHandshake, "the server did not answer (no handshake)")
}

// isOVPNTest reports whether measuring a profile starts an OpenVPN test
// connection.
func (c *Core) isOVPNTest(id string) bool {
	if c.opts.ProbeOVPN == nil || c.liveProber(id) != nil {
		return false
	}
	p, err := c.Store.Get(id)
	return err == nil && p.Protocol == config.ProtoOpenVPN
}

func (c *Core) parsedProfile(id string) (*config.Parsed, error) {
	sec, err := c.Store.Secret(id)
	if err != nil {
		return nil, err
	}
	return config.Parse(sec.Text, nil)
}

func findRegion(g gameping.Game, id string) (gameping.Region, error) {
	if len(g.Regions) == 0 {
		return gameping.Region{}, rpcErr("not_found", "no servers are known for %s", g.Name.En)
	}
	if id == "" {
		return g.Regions[0], nil
	}
	for _, r := range g.Regions {
		if r.ID == id {
			return r, nil
		}
	}
	return gameping.Region{}, rpcErr("not_found", "unknown region %q", id)
}

// GameTestParams are the parameters of games.test.
type GameTestParams struct {
	GameID   string   `json:"gameId"`
	RegionID string   `json:"regionId"`
	IDs      []string `json:"ids"`
	// Direct adds a measurement without VPN for comparison.
	Direct bool `json:"direct"`
}

// Events of the game tests; they are also the kinds of the job.
const (
	eventGameTest    = "gametest"
	eventGameRegions = "gameregions"
)

// beginGameJob starts a game or region test, ending the one before.
func (c *Core) beginGameJob(kind string) (r *run, say func(map[string]any) bool) {
	r = c.games.job.begin(kind, 5*time.Minute, func(kind string) {
		c.Bus.Publish(kind, map[string]any{"state": "cancelled"})
	})
	return r, func(m map[string]any) bool {
		return r.report(func() { c.Bus.Publish(kind, m) })
	}
}

// measureGame measures one region through the given profiles (DirectID:
// without VPN) and ranks them. report is called for each result. ok is
// false when the test was cut short.
func (c *Core) measureGame(ctx context.Context, region gameping.Region, ids []string, report func(GameEntry)) (entries []GameEntry, ok bool) {
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, 3)
	)
	add := func(id string, r gameping.Result, code string) {
		if ctx.Err() != nil {
			return // says nothing about the profile
		}
		e := GameEntry{ProfileID: id, Result: r, ErrorCode: code}
		mu.Lock()
		entries = append(entries, e)
		mu.Unlock()
		if report != nil {
			report(e)
		}
	}
	for _, id := range ids {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			if id == DirectID {
				add(id, gameping.MeasureRegion(ctx, bypass(c), region, gameping.Options{}), "")
				return
			}
			// OpenVPN test connections wait for their own slots.
			if !c.isOVPNTest(id) {
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()
			}
			pr, release, err := c.profileProber(ctx, id)
			if err != nil {
				code := tunnel.ErrorCode(err)
				var re *RPCError
				if errors.As(err, &re) {
					code = re.Code
				}
				add(id, gameping.Result{Grade: gameping.GradeNone, Error: err.Error()}, code)
				return
			}
			defer release()
			add(id, gameping.MeasureRegion(ctx, pr, region, gameping.Options{}), "")
		}(id)
	}
	wg.Wait()
	gameping.Sort(entries, func(e GameEntry) gameping.Result { return e.Result })
	return entries, ctx.Err() == nil
}

func (c *Core) profileIDs() []string {
	var ids []string
	for _, p := range c.Store.List() {
		ids = append(ids, p.ID)
	}
	return ids
}

// gameTest measures one region through every profile and ranks them.
func (c *Core) gameTest(ctx context.Context, p GameTestParams) (map[string]any, error) {
	g, err := c.games.catalog.Game(ctx, p.GameID)
	if err != nil {
		return nil, rpcErr("not_found", "%v", err)
	}
	region, err := findRegion(g, p.RegionID)
	if err != nil {
		return nil, err
	}
	ids := p.IDs
	if len(ids) == 0 {
		ids = c.profileIDs()
	}
	with := func(m map[string]any) map[string]any {
		m["gameId"], m["regionId"] = g.ID, region.ID
		return m
	}
	r, say := c.beginGameJob(eventGameTest)
	say(with(map[string]any{"state": "start", "ids": ids}))
	c.background(func() {
		all := ids
		if p.Direct {
			all = append([]string{DirectID}, ids...)
		}
		entries, complete := c.measureGame(r.ctx, region, all, func(e GameEntry) {
			say(with(map[string]any{"entry": e}))
		})
		rk := GameRanking{GameID: g.ID, RegionID: region.ID, At: time.Now().UTC(), Entries: entries}
		r.finish(func() {
			if complete {
				c.games.keep(rk)
			}
			c.Bus.Publish(eventGameTest, with(map[string]any{"state": "done", "ranking": rk}))
		})
	})
	return with(map[string]any{"count": len(ids)}), nil
}

// bestForGame returns the profile with the lowest ping to a game region,
// testing first when the last ranking is too old.
func (c *Core) bestForGame(ctx context.Context, gameID, regionID string, testing func(gameID, regionID string)) string {
	g, err := c.games.catalog.Game(ctx, gameID)
	if err != nil {
		return ""
	}
	region, err := findRegion(g, regionID)
	if err != nil {
		return ""
	}
	rk, ok := c.games.ranking(g.ID, region.ID)
	if !ok || time.Since(rk.At) > qualityMaxAge {
		testing(g.ID, region.ID)
		entries, complete := c.measureGame(ctx, region, c.profileIDs(), nil)
		rk = GameRanking{GameID: g.ID, RegionID: region.ID, At: time.Now().UTC(), Entries: entries}
		if complete {
			c.games.keep(rk)
			c.Bus.Publish(eventGameTest, map[string]any{"state": "done", "gameId": g.ID, "regionId": region.ID, "ranking": rk})
		}
	}
	for _, e := range rk.Entries {
		if e.Result.OK && e.ProfileID != DirectID {
			if _, err := c.Store.Get(e.ProfileID); err == nil {
				return e.ProfileID
			}
		}
	}
	return ""
}

// gameRegions measures every region of a game through one profile (or
// directly when profileID is DirectID) to find the closest region.
func (c *Core) gameRegions(ctx context.Context, gameID, profileID string) (map[string]any, error) {
	g, err := c.games.catalog.Game(ctx, gameID)
	if err != nil {
		return nil, rpcErr("not_found", "%v", err)
	}
	if profileID == "" {
		if _, active := c.Manager.ActiveConn(); active != "" {
			profileID = active
		} else {
			profileID = DirectID
		}
	}
	with := func(m map[string]any) map[string]any {
		m["gameId"], m["profileId"] = g.ID, profileID
		return m
	}
	r, say := c.beginGameJob(eventGameRegions)
	say(with(map[string]any{"state": "start", "count": len(g.Regions)}))
	c.background(func() {
		pr, release := bypass(c), func() {}
		if profileID != DirectID {
			var err error
			pr, release, err = c.profileProber(r.ctx, profileID)
			if err != nil {
				r.finish(func() {
					c.Bus.Publish(eventGameRegions, with(map[string]any{"state": "done", "error": err.Error(), "errorCode": tunnel.ErrorCode(err)}))
				})
				return
			}
		}
		defer release()
		type item struct {
			RegionID string          `json:"regionId"`
			Result   gameping.Result `json:"result"`
		}
		var (
			mu    sync.Mutex
			items []item
			wg    sync.WaitGroup
			sem   = make(chan struct{}, 4)
		)
		for _, rg := range g.Regions {
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-r.ctx.Done():
					return
				}
				defer func() { <-sem }()
				res := gameping.MeasureRegion(r.ctx, pr, rg, gameping.Options{})
				if r.ctx.Err() != nil {
					return
				}
				mu.Lock()
				items = append(items, item{rg.ID, res})
				mu.Unlock()
				say(with(map[string]any{"regionId": rg.ID, "result": res}))
			}()
		}
		wg.Wait()
		sort.SliceStable(items, func(i, j int) bool { return gameping.Better(items[i].Result, items[j].Result) })
		r.finish(func() {
			c.Bus.Publish(eventGameRegions, with(map[string]any{"state": "done", "ranking": items}))
		})
	})
	return with(map[string]any{"count": len(g.Regions)}), nil
}

func bypass(c *Core) gameping.Prober {
	if c.opts.Bypass != nil {
		return c.opts.Bypass()
	}
	return bypassProber()
}

func (c *Core) registerGameMethods() {
	c.methods["games.list"] = typed(func(ctx context.Context, _ empty) (gameping.Info, error) {
		return c.games.catalog.Info(), nil
	})
	c.methods["games.get"] = typed(func(ctx context.Context, p idParam) (gameping.Game, error) {
		g, err := c.games.catalog.Game(ctx, p.ID)
		if err != nil {
			return gameping.Game{}, rpcErr("not_found", "%v", err)
		}
		return g, nil
	})
	c.methods["games.refresh"] = typed(func(ctx context.Context, _ empty) (map[string]any, error) {
		changed, err := c.games.catalog.Refresh(ctx)
		if err != nil {
			return nil, rpcErr("fetch_failed", "cannot update the game list: %v", err)
		}
		return map[string]any{"changed": changed, "updated": c.games.catalog.Info().Updated}, nil
	})
	c.methods["games.test"] = typed(func(ctx context.Context, p GameTestParams) (map[string]any, error) {
		return c.gameTest(ctx, p)
	})
	c.methods["games.regions"] = typed(func(ctx context.Context, p struct {
		GameID    string `json:"gameId"`
		ProfileID string `json:"profileId"`
	}) (map[string]any, error) {
		return c.gameRegions(ctx, p.GameID, p.ProfileID)
	})
	c.methods["games.last"] = typed(func(ctx context.Context, p struct {
		GameID   string `json:"gameId"`
		RegionID string `json:"regionId"`
	}) (*GameRanking, error) {
		if rk, ok := c.games.ranking(p.GameID, p.RegionID); ok {
			return &rk, nil
		}
		return nil, nil
	})
	c.methods["games.cancel"] = typed(func(ctx context.Context, _ empty) (empty, error) {
		c.games.job.stop()
		return empty{}, nil
	})
}

// refreshGamesLoop keeps the shared game list current (daily).
func (c *Core) refreshGamesLoop(stop <-chan struct{}) {
	t := time.NewTimer(20 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		if !c.backgroundPaused() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			if changed, err := c.games.catalog.Refresh(ctx); err != nil {
				c.Log.Logf("game list update failed: %v", err)
			} else if changed {
				c.Log.Logf("game list updated to %s", c.games.catalog.Info().Updated)
				c.Bus.Publish("games", nil)
			}
			if err := c.refreshIranList(ctx); err != nil {
				c.Log.Logf("Iran IP list update failed: %v", err)
			}
			cancel()
		}
		t.Reset(24 * time.Hour)
	}
}
