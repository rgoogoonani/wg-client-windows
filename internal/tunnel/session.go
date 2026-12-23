package tunnel

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/stats"
)

// session is one Connect: it lasts until the user disconnects or connects
// elsewhere, or the connection fails for good.
type session struct {
	m        *Manager
	id       int
	req      *Request      // replaced under m.mu when the settings change
	patience time.Duration // how long the first connection may take

	everConnected bool
	rx, tx        uint64 // over all connections of this session
}

// run keeps the session connected until ctx is cancelled or it fails for
// good.
func (s *session) run(ctx context.Context) {
	m := s.m
	started := time.Now()
	attempt := 0
	for ctx.Err() == nil {
		req := s.request()
		conn, err := m.Driver.Connect(ctx, req)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			warning := ErrorCode(err)
			if !IsFatal(err) && !m.online() {
				warning = CodeNoNetwork // not this profile's fault
			} else {
				attempt++
			}
			m.logf("connecting %q failed (attempt %d): %v", req.Name, attempt, err)
			retry := !IsFatal(err) && (s.everConnected && m.Settings.Get().AutoReconnect ||
				!s.everConnected && (attempt < initialAttempts || time.Since(started) < s.patience))
			if !retry {
				s.giveUp(err)
				return
			}
			m.setStatus(s.id, func(st *Status) {
				st.State = s.waitingState()
				st.Warning = warning
				st.Error = err.Error()
				st.ErrorCode = ErrorCode(err)
			})
			if !sleepCtx(ctx, backoffSteps[min(max(attempt, 1)-1, len(backoffSteps)-1)]) {
				return
			}
			continue
		}

		m.mu.Lock()
		if s.id == m.session {
			m.conn = conn
		}
		m.mu.Unlock()
		if now := s.request(); now != req {
			if r, ok := conn.(interface{ SetRules(*Request) }); ok {
				r.SetRules(now) // changed while connecting
			}
		}
		err = s.watch(ctx, conn)
		_ = conn.Close()
		m.mu.Lock()
		if m.conn == conn {
			m.conn = nil
		}
		m.mu.Unlock()
		if err == nil || ctx.Err() != nil {
			return
		}
		// The connection died on its own.
		m.logf("connection %q dropped: %v", req.Name, err)
		if !m.Settings.Get().AutoReconnect || IsFatal(err) {
			s.giveUp(err)
			return
		}
		m.setStatus(s.id, func(st *Status) {
			st.State = s.waitingState()
			st.RxRate, st.TxRate = 0, 0
		})
		attempt++
		if s.everConnected {
			attempt = 1
		} else if attempt >= initialAttempts && time.Since(started) >= s.patience {
			s.giveUp(err)
			return
		}
		if !sleepCtx(ctx, backoffSteps[min(attempt-1, len(backoffSteps)-1)]) {
			return
		}
	}
}

func (s *session) waitingState() State {
	if s.everConnected {
		return StateReconnecting
	}
	return StateConnecting
}

func (s *session) giveUp(err error) {
	blocked := false
	s.m.setStatus(s.id, func(st *Status) {
		st.State = StateError
		st.Error, st.ErrorCode, st.Warning = err.Error(), ErrorCode(err), ""
		st.RxRate, st.TxRate = 0, 0
		blocked = s.m.guarded
	})
	if s.everConnected {
		s.m.notify(NotifyDisconnected, map[string]any{"profile": s.request().Name, "error": err.Error(), "blocked": blocked})
	}
	s.m.failed(s.id, s.request().ProfileID, err)
}

// usage turns a connection's running totals into the increments the
// statistics need.
type usage struct {
	last Snapshot
	apps map[string]stats.Counter
}

// add records what was used since the previous snapshot.
func (u *usage) add(rec *stats.Recorder, profileID string, snap Snapshot) stats.Counter {
	since := func(now, before uint64) uint64 {
		if now < before {
			return now // the counter started again
		}
		return now - before
	}
	if snap.Rx == 0 && snap.Tx == 0 {
		// A connection that is being torn down has no totals any more.
		return stats.Counter{}
	}
	d := stats.Counter{Rx: since(snap.Rx, u.last.Rx), Tx: since(snap.Tx, u.last.Tx)}
	u.last = snap
	rec.Add(profileID, d)
	if u.apps == nil {
		u.apps = map[string]stats.Counter{}
	}
	for app, c := range snap.Apps {
		p := u.apps[app]
		rec.AddApp(profileID, app, stats.Counter{Rx: since(c.Rx, p.Rx), Tx: since(c.Tx, p.Tx)})
		u.apps[app] = c
	}
	return d
}

// Timing of silence (variables so tests can shorten them).
var (
	staleHandshake = 195 * time.Second // REJECT_AFTER_TIME + slack
	// A WireGuard server answers data within 10 s, if only with a
	// keepalive. After quietLimit without an answer the tunnel is given
	// a push, and after quietGrace more it counts as lost.
	quietLimit = 20 * time.Second
	quietGrace = 6 * time.Second
	// Keepalives need no answer: at least this many ticks with this many
	// bytes must have gone unanswered.
	quietTicks = 4
	quietBytes = uint64(1000)
)

// silence notices that a tunnel still sends but nothing comes back.
type silence struct {
	since  time.Time // first unanswered data
	ticks  int
	bytes  uint64
	pushed time.Time
	// asked is when the tunnel first asked for new keys after the old ones
	// had expired. An idle tunnel does not ask, it lets them expire.
	asked time.Time
}

// note records one tick's traffic.
func (q *silence) note(now, handshake time.Time, d stats.Counter) {
	if d.Rx > 0 {
		*q = silence{asked: q.asked}
	} else if d.Tx > 0 {
		if q.ticks == 0 {
			q.since = now
		}
		q.ticks++
		q.bytes += d.Tx
	}
	if now.Sub(handshake) <= staleHandshake {
		q.asked = time.Time{}
	} else if d.Tx > 0 && q.asked.IsZero() {
		q.asked = now
	}
}

// suspect reports whether data went unanswered for too long.
func (q *silence) suspect(now time.Time) bool {
	return q.ticks >= quietTicks && q.bytes >= quietBytes && now.Sub(q.since) > quietLimit
}

// lost reports whether the tunnel is dead: it did not answer after a push
// either, or it asks for new keys (every 5 s) and does not get them.
func (q *silence) lost(now time.Time) bool {
	return !q.pushed.IsZero() && now.Sub(q.pushed) > quietGrace ||
		!q.asked.IsZero() && now.Sub(q.asked) > quietGrace
}

// watch follows one connection until ctx is cancelled (nil) or the
// connection fails.
func (s *session) watch(ctx context.Context, conn Conn) error {
	m, req := s.m, s.request()
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()

	started := time.Now()
	lastTick := started
	var (
		used           usage
		quiet          silence
		lastRefresh    time.Time
		rxRate, txRate float64
		quotaCheck     time.Time
		onlineCheck    time.Time
		connected      bool
		refreshing     atomic.Bool
	)
	online := true
	account := func(snap Snapshot) stats.Counter {
		d := used.add(m.Stats, req.ProfileID, snap)
		s.rx += d.Rx
		s.tx += d.Tx
		return d
	}
	// What was used since the last tick counts, too.
	defer func() { account(conn.Snapshot()) }()
	// refresh gives the tunnel a push without holding up this loop.
	refresh := func(now time.Time, why string) {
		lastRefresh = now
		if !refreshing.CompareAndSwap(false, true) {
			return
		}
		m.logf("%s; refreshing the tunnel", why)
		go func() {
			defer refreshing.Store(false)
			if err := conn.Refresh(); err != nil && ctx.Err() == nil {
				m.logf("refreshing the tunnel failed: %v", err)
			}
		}()
	}

	for {
		var now time.Time
		select {
		case <-ctx.Done():
			return nil
		case <-conn.Done():
			if err := conn.Err(); err != nil {
				return err
			}
			return errors.New("the tunnel stopped unexpectedly")
		case now = <-ticker.C:
		}
		snap := conn.Snapshot()
		d := account(snap)
		dt := now.Sub(lastTick).Seconds()
		slept := now.Round(0).Sub(lastTick.Round(0)) > wakeGap
		lastTick = now
		if dt > 0 {
			const alpha = 0.6
			rxRate = alpha*float64(d.Rx)/dt + (1-alpha)*rxRate
			txRate = alpha*float64(d.Tx)/dt + (1-alpha)*txRate
		}
		quiet.note(now, snap.LastHandshake, d)

		if now.Sub(onlineCheck) >= onlineEvery {
			onlineCheck = now
			back := m.online()
			if back && !online {
				refresh(now, "the network is back")
				quiet = silence{}
			}
			online = back
		}
		if slept {
			refresh(now, "the computer woke up")
			quiet = silence{}
		}

		// Derive the state.
		state := StateConnecting
		warning := ""
		switch {
		case !online:
			state = s.waitingState()
			warning = CodeNoNetwork
		case snap.Up:
			state = StateConnected
		case snap.SelfHealing:
			state = s.waitingState()
			if now.Sub(started) > noHandshakeWarning && !s.everConnected {
				warning = CodeNoHandshake
			}
		case !snap.LastHandshake.IsZero():
			state = StateConnected
			if quiet.suspect(now) && quiet.pushed.IsZero() {
				quiet.pushed = now
				refresh(now, "no answer from the server")
			}
			if quiet.lost(now) {
				state = StateReconnecting
				if now.Sub(lastRefresh) > refreshInterval {
					refresh(now, "still no answer from the server")
				}
			}
		default:
			state = s.waitingState()
			if now.Sub(started) > noHandshakeWarning {
				warning = CodeNoHandshake
				if now.Sub(lastRefresh) > refreshInterval {
					refresh(now, "the server does not answer")
				}
			}
		}

		became := state == StateConnected && !connected
		connected = state == StateConnected
		if became && s.current() {
			// From now on the kill switch holds even without a tunnel.
			cur := s.request().Settings
			m.setGuard(wantsGuard(cur) && snap.Full, cur)
		}
		m.setStatus(s.id, func(st *Status) {
			if became && st.Since.IsZero() {
				st.Since = now
			}
			if connected {
				st.Error, st.ErrorCode = "", ""
			}
			st.State = state
			st.Warning = warning
			st.Rx, st.Tx = s.rx, s.tx
			st.RxRate, st.TxRate = rxRate, txRate
			st.LastHandshake = snap.LastHandshake
			st.LocalIP = snap.LocalIP
			st.Detail = snap.Detail
		})
		if became {
			kind := NotifyConnected
			if s.everConnected {
				kind = NotifyReconnected
			}
			m.notify(kind, map[string]any{"profile": req.Name})
			s.everConnected = true
			go m.lookupIP(ctx, s.id, conn)
		}
		if now.Sub(quotaCheck) > quotaInterval {
			quotaCheck = now
			m.checkQuota(req.ProfileID)
		}
	}
}

func (s *session) request() *Request {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	return s.req
}

// current reports whether the session is still the manager's.
func (s *session) current() bool {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	return s.id == s.m.session
}
