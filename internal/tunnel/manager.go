package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/stats"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
)

// Timing knobs (variables so tests can shorten them).
var (
	tickInterval       = time.Second
	noHandshakeWarning = 15 * time.Second
	staleHandshake     = 195 * time.Second // REJECT_AFTER_TIME + slack
	refreshInterval    = 30 * time.Second
	initialAttempts    = 4
	backoffSteps       = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second, 30 * time.Second}
	flushInterval      = time.Minute
	quotaInterval      = 30 * time.Second
)

// Notification kinds sent through OnNotify.
const (
	NotifyConnected    = "connected"
	NotifyDisconnected = "disconnected" // unexpected drop
	NotifyReconnected  = "reconnected"
	NotifyQuota80      = "quota80"
	NotifyQuota100     = "quota100"
)

// Manager owns the single active VPN connection.
type Manager struct {
	Store    *store.Store
	Settings *store.SettingsStore
	Stats    *stats.Recorder
	Driver   Driver
	Logf     func(format string, args ...any)
	// OnStatus is called (from a single goroutine at a time) on every
	// status change and once per tick while connected.
	OnStatus func(Status)
	// OnNotify reports events worth a desktop notification.
	OnNotify func(kind string, data map[string]any)
	// OnFailed is called (in its own goroutine) when a session gives up:
	// the profile could not connect or the connection died for good.
	OnFailed func(profileID string, err error)
	// IPInfo looks up the public IP and country through the tunnel.
	IPInfo func(ctx context.Context, c Conn) (ip, country string, latency time.Duration, err error)

	mu      sync.Mutex
	status  Status
	cancel  context.CancelFunc
	done    chan struct{}
	conn    Conn
	session int
	quota   map[string]string // profileID -> last quota notification ("80"/"100") + period

	flushOnce sync.Once
	stopFlush chan struct{}
}

func (m *Manager) logf(format string, args ...any) {
	if m.Logf != nil {
		m.Logf(format, args...)
	}
}

// Start begins background work (periodic stats flushing).
func (m *Manager) Start() {
	m.mu.Lock()
	m.status = Status{State: StateDisconnected}
	m.quota = map[string]string{}
	m.stopFlush = make(chan struct{})
	stop := m.stopFlush
	m.mu.Unlock()
	go func() {
		t := time.NewTicker(flushInterval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if err := m.Stats.Flush(); err != nil {
					m.logf("saving usage statistics failed: %v", err)
				}
			case <-stop:
				return
			}
		}
	}()
}

// Status returns the current status.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

func (m *Manager) setStatus(sess int, fn func(*Status)) {
	m.mu.Lock()
	if sess != m.session {
		m.mu.Unlock()
		return
	}
	fn(&m.status)
	st := m.status
	cb := m.OnStatus
	m.mu.Unlock()
	if cb != nil {
		cb(st)
	}
}

func (m *Manager) failed(sess int, profileID string, err error) {
	m.mu.Lock()
	current := sess == m.session
	m.mu.Unlock()
	if current && m.OnFailed != nil {
		go m.OnFailed(profileID, err)
	}
}

func (m *Manager) notify(kind string, data map[string]any) {
	if m.OnNotify != nil {
		m.OnNotify(kind, data)
	}
}

// ActiveProfileID returns the profile being connected or connected, or "".
func (m *Manager) ActiveProfileID() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.status.State == StateDisconnected || m.status.State == StateError {
		return ""
	}
	return m.status.ProfileID
}

// Connect switches to the given profile. It returns once the connection
// attempt has started; progress is reported through OnStatus.
func (m *Manager) Connect(profileID string) error {
	prof, err := m.Store.Get(profileID)
	if err != nil {
		return err
	}
	if prof.NeedsCredentials {
		return Fatalf(CodeCredentialsRequired, "this profile needs a username and password")
	}
	sec, err := m.Store.Secret(profileID)
	if err != nil {
		return err
	}
	var lookup config.FileLookup
	parsed, err := config.Parse(sec.Text, lookup)
	if err != nil {
		return Fatalf(CodeConfigInvalid, "the saved config is invalid: %v", err)
	}
	settings := m.Settings.Get()

	m.stopCurrent()

	m.mu.Lock()
	m.session++
	sess := m.session
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	done := make(chan struct{})
	m.done = done
	m.status = Status{
		State:       StateConnecting,
		ProfileID:   prof.ID,
		ProfileName: prof.Name,
		Protocol:    string(prof.Protocol),
		Split:       settings.Split.Mode != store.SplitOff,
		KillSwitch:  settings.KillSwitch,
	}
	st := m.status
	cb := m.OnStatus
	m.mu.Unlock()
	if cb != nil {
		cb(st)
	}

	_, _ = m.Store.Update(prof.ID, func(p *store.Profile) error { p.LastUsedAt = time.Now().UTC(); return nil })
	_, _ = m.Settings.Update(func(s *store.Settings) { s.LastProfileID = prof.ID })

	req := &Request{
		ProfileID: prof.ID,
		Name:      prof.Name,
		Parsed:    parsed,
		Secret:    sec,
		Settings:  settings,
		Logf:      m.Logf,
	}
	go func() {
		defer close(done)
		m.run(ctx, sess, req)
	}()
	return nil
}

// stopCurrent cancels the active session and waits for it to finish.
func (m *Manager) stopCurrent() {
	m.mu.Lock()
	cancel, done := m.cancel, m.done
	m.cancel, m.done = nil, nil
	if cancel != nil && m.status.State != StateDisconnected && m.status.State != StateError {
		m.status.State = StateDisconnecting
		st := m.status
		cb := m.OnStatus
		m.mu.Unlock()
		if cb != nil {
			cb(st)
		}
	} else {
		m.mu.Unlock()
	}
	if cancel != nil {
		cancel()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			m.logf("timed out waiting for the tunnel to stop")
		}
	}
}

// Disconnect stops the active connection.
func (m *Manager) Disconnect() {
	m.stopCurrent()
	m.mu.Lock()
	m.session++
	m.status = Status{State: StateDisconnected}
	st := m.status
	cb := m.OnStatus
	m.mu.Unlock()
	if cb != nil {
		cb(st)
	}
	_ = m.Stats.Flush()
}

// Close disconnects and stops background work.
func (m *Manager) Close() {
	m.Disconnect()
	m.mu.Lock()
	if m.stopFlush != nil {
		close(m.stopFlush)
		m.stopFlush = nil
	}
	m.mu.Unlock()
	_ = m.Stats.Flush()
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// run drives one session until ctx is cancelled or it fails for good.
func (m *Manager) run(ctx context.Context, sess int, req *Request) {
	attempt := 0
	everConnected := false
	for {
		if ctx.Err() != nil {
			return
		}
		conn, err := m.Driver.Connect(ctx, req)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			attempt++
			m.logf("connecting %q failed (attempt %d): %v", req.Name, attempt, err)
			retry := !IsFatal(err) && req.Settings.AutoReconnect && (everConnected || attempt < initialAttempts)
			if !retry {
				m.setStatus(sess, func(s *Status) {
					s.State = StateError
					s.Error = err.Error()
					s.ErrorCode = ErrorCode(err)
					s.RxRate, s.TxRate = 0, 0
				})
				if everConnected {
					m.notify(NotifyDisconnected, map[string]any{"profile": req.Name, "error": err.Error()})
				}
				m.failed(sess, req.ProfileID, err)
				return
			}
			m.setStatus(sess, func(s *Status) {
				if everConnected {
					s.State = StateReconnecting
				} else {
					s.State = StateConnecting
				}
				s.Warning = ErrorCode(err)
				s.Error = err.Error()
			})
			step := backoffSteps[min(attempt-1, len(backoffSteps)-1)]
			if !sleepCtx(ctx, step) {
				return
			}
			continue
		}

		m.mu.Lock()
		if sess == m.session {
			m.conn = conn
		}
		m.mu.Unlock()

		result := m.monitor(ctx, sess, req, conn, &everConnected)
		_ = conn.Close()
		m.mu.Lock()
		if m.conn == conn {
			m.conn = nil
		}
		m.mu.Unlock()
		if result == nil || ctx.Err() != nil {
			return
		}
		// The connection died on its own.
		m.logf("connection %q dropped: %v", req.Name, result)
		if !req.Settings.AutoReconnect || IsFatal(result) {
			m.setStatus(sess, func(s *Status) {
				s.State = StateError
				s.Error = result.Error()
				s.ErrorCode = ErrorCode(result)
				s.RxRate, s.TxRate = 0, 0
			})
			m.notify(NotifyDisconnected, map[string]any{"profile": req.Name, "error": result.Error()})
			m.failed(sess, req.ProfileID, result)
			return
		}
		m.setStatus(sess, func(s *Status) {
			s.State = StateReconnecting
			s.RxRate, s.TxRate = 0, 0
		})
		attempt = 1
		if !sleepCtx(ctx, backoffSteps[0]) {
			return
		}
	}
}

// monitor polls the connection once per tick. It returns nil when ctx is
// cancelled and an error when the connection failed.
func (m *Manager) monitor(ctx context.Context, sess int, req *Request, conn Conn, everConnected *bool) error {
	started := time.Now()
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()

	var last Snapshot
	lastApps := map[string]stats.Counter{}
	lastTick := time.Now()
	lastRefresh := time.Time{}
	lastTxAt := time.Time{}
	lastRxAt := time.Now()
	connectedNow := false
	var rxRate, txRate float64
	quotaCheck := time.Time{}
	sessionRx, sessionTx := uint64(0), uint64(0)

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-conn.Done():
			err := conn.Err()
			if err == nil {
				err = errors.New("the tunnel stopped unexpectedly")
			}
			return err
		case now := <-ticker.C:
			snap := conn.Snapshot()
			dt := now.Sub(lastTick).Seconds()
			lastTick = now
			var d stats.Counter
			if snap.Rx >= last.Rx {
				d.Rx = snap.Rx - last.Rx
			} else {
				d.Rx = snap.Rx // counter reset (driver restarted internally)
			}
			if snap.Tx >= last.Tx {
				d.Tx = snap.Tx - last.Tx
			} else {
				d.Tx = snap.Tx
			}
			last = snap
			sessionRx += d.Rx
			sessionTx += d.Tx
			m.Stats.Add(req.ProfileID, d)
			for app, c := range snap.Apps {
				p := lastApps[app]
				var ad stats.Counter
				if c.Rx >= p.Rx {
					ad.Rx = c.Rx - p.Rx
				}
				if c.Tx >= p.Tx {
					ad.Tx = c.Tx - p.Tx
				}
				m.Stats.AddApp(req.ProfileID, app, ad)
				lastApps[app] = c
			}
			if dt > 0 {
				const alpha = 0.6
				rxRate = alpha*float64(d.Rx)/dt + (1-alpha)*rxRate
				txRate = alpha*float64(d.Tx)/dt + (1-alpha)*txRate
			}
			if d.Tx > 0 {
				lastTxAt = now
			}
			if d.Rx > 0 {
				lastRxAt = now
			}

			// Derive the state.
			state := StateConnecting
			warning := ""
			switch {
			case snap.Up:
				state = StateConnected
			case snap.Reconnecting:
				state = StateReconnecting
			case !snap.LastHandshake.IsZero():
				age := now.Sub(snap.LastHandshake)
				stuck := age > staleHandshake && !lastTxAt.IsZero() && lastTxAt.After(lastRxAt.Add(5*time.Second))
				if stuck {
					state = StateReconnecting
				} else {
					state = StateConnected
				}
			default:
				if *everConnected || connectedNow {
					state = StateReconnecting
				}
				if now.Sub(started) > noHandshakeWarning {
					warning = CodeNoHandshake
				}
			}
			if state == StateReconnecting && now.Sub(lastRefresh) > refreshInterval && !snap.LastHandshake.IsZero() {
				lastRefresh = now
				if err := conn.Refresh(); err != nil {
					m.logf("refreshing tunnel failed: %v", err)
				}
			}
			if state == StateConnecting && warning == CodeNoHandshake && now.Sub(lastRefresh) > refreshInterval {
				lastRefresh = now
				_ = conn.Refresh()
			}

			becameConnected := state == StateConnected && !connectedNow
			if state == StateConnected {
				connectedNow = true
			} else if state == StateReconnecting {
				connectedNow = false
			}
			m.setStatus(sess, func(s *Status) {
				if becameConnected {
					if s.Since.IsZero() {
						s.Since = now
					}
					s.Error, s.ErrorCode = "", ""
				}
				s.State = state
				s.Warning = warning
				s.Rx, s.Tx = sessionRx, sessionTx
				s.RxRate, s.TxRate = rxRate, txRate
				s.LastHandshake = snap.LastHandshake
				s.LocalIP = snap.LocalIP
				s.Detail = snap.Detail
			})
			if becameConnected {
				if *everConnected {
					m.notify(NotifyReconnected, map[string]any{"profile": req.Name})
				} else {
					m.notify(NotifyConnected, map[string]any{"profile": req.Name})
				}
				*everConnected = true
				go m.lookupIP(ctx, sess, conn)
			}
			if now.Sub(quotaCheck) > quotaInterval {
				quotaCheck = now
				m.checkQuota(req.ProfileID)
			}
		}
	}
}

// The public IP lookup is tried this many times after connecting.
var (
	lookupTries      = 3
	lookupRetryDelay = 3 * time.Second
)

func (m *Manager) lookupIP(ctx context.Context, sess int, conn Conn) {
	if m.IPInfo == nil {
		return
	}
	// Right after connecting, DNS on the new route may not answer yet: a
	// few tries keep the screen from showing no public IP.
	var (
		ip, country string
		lat         time.Duration
		err         error
	)
	for try := 0; try < lookupTries; try++ {
		if try > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(lookupRetryDelay):
			}
		}
		cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		ip, country, lat, err = m.IPInfo(cctx, conn)
		cancel()
		if err == nil || ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		if ctx.Err() == nil {
			m.logf("public IP lookup failed: %v", err)
		}
		return
	}
	m.setStatus(sess, func(s *Status) {
		s.PublicIP, s.Country = ip, country
		s.LatencyMs = int(lat / time.Millisecond)
	})
}

// MeasureLatency refreshes the public IP / latency of the active connection.
func (m *Manager) MeasureLatency(ctx context.Context) (Status, error) {
	m.mu.Lock()
	conn, sess := m.conn, m.session
	m.mu.Unlock()
	if conn == nil || m.IPInfo == nil {
		return m.Status(), ErrNotConnected
	}
	ip, country, lat, err := m.IPInfo(ctx, conn)
	if err != nil {
		return m.Status(), err
	}
	m.setStatus(sess, func(s *Status) {
		s.PublicIP, s.Country = ip, country
		s.LatencyMs = int(lat / time.Millisecond)
	})
	return m.Status(), nil
}

func (m *Manager) checkQuota(profileID string) {
	p, err := m.Store.Get(profileID)
	if err != nil || p.Quota == nil || p.Quota.LimitBytes == 0 {
		return
	}
	var used stats.Counter
	period := "total"
	if p.Quota.Period == "month" {
		start := m.Stats.QuotaPeriodStart(p.Quota.ResetDay)
		used = m.Stats.UsageSince(profileID, start)
		period = start.Format("2006-01-02")
	} else {
		used = m.Stats.TotalUsage(profileID)
	}
	pct := float64(used.Total()) / float64(p.Quota.LimitBytes) * 100
	level := ""
	switch {
	case pct >= 100:
		level = "100"
	case pct >= 80:
		level = "80"
	default:
		return
	}
	key := level + "@" + period
	m.mu.Lock()
	prev := m.quota[profileID]
	if prev == key || (level == "80" && prev == "100@"+period) {
		m.mu.Unlock()
		return
	}
	m.quota[profileID] = key
	m.mu.Unlock()
	kind := NotifyQuota80
	if level == "100" {
		kind = NotifyQuota100
	}
	m.notify(kind, map[string]any{"profile": p.Name, "used": used.Total(), "limit": p.Quota.LimitBytes})
}

// DescribeError is a helper for logs.
func DescribeError(err error) string {
	if err == nil {
		return ""
	}
	return fmt.Sprintf("%s (%s)", err.Error(), ErrorCode(err))
}

// ErrNotConnected is returned when an operation needs an active connection.
var ErrNotConnected = errors.New("not connected")

// ActiveConn returns the live driver connection and its profile id, or nil
// when nothing is connected.
func (m *Manager) ActiveConn() (Conn, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.conn == nil {
		return nil, ""
	}
	return m.conn, m.status.ProfileID
}

// DialContext dials through the active connection.
func (m *Manager) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	c, _ := m.ActiveConn()
	if c == nil {
		return nil, ErrNotConnected
	}
	return c.DialContext(ctx, network, addr)
}
