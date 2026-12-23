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
	refreshInterval    = 30 * time.Second
	initialAttempts    = 4
	backoffSteps       = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second, 30 * time.Second}
	flushInterval      = time.Minute
	quotaInterval      = 30 * time.Second
	// wakeGap is a jump of the clock that means the computer slept.
	wakeGap = 20 * time.Second
	// onlineEvery is how often the physical network is looked at.
	onlineEvery = 3 * time.Second
	// autoPatience is how long the connection made at startup keeps
	// trying: the network may take a while to be ready.
	autoPatience = 10 * time.Minute
)

// Notification kinds sent through OnNotify.
const (
	NotifyConnected    = "connected"
	NotifyDisconnected = "disconnected" // unexpected drop
	NotifyReconnected  = "reconnected"
	NotifyQuota80      = "quota80"
	NotifyQuota100     = "quota100"
)

// ErrSuperseded is returned by ConnectIf when the user (or somebody else)
// connected or disconnected in the meantime.
var ErrSuperseded = errors.New("another connection was requested meanwhile")

// Manager owns the single active VPN connection.
type Manager struct {
	Store    *store.Store
	Settings *store.SettingsStore
	Stats    *stats.Recorder
	Driver   Driver
	Logf     func(format string, args ...any)
	// OnStatus is called on every status change and once per tick while
	// connected, one call at a time and in order. It must not call back.
	OnStatus func(Status)
	// OnNotify reports events worth a desktop notification.
	OnNotify func(kind string, data map[string]any)
	// OnFailed is called (in its own goroutine) when a session gives up:
	// the profile could not connect or the connection died for good.
	// session can be passed to ConnectIf.
	OnFailed func(session int, profileID string, err error)
	// IPInfo looks up the public IP and country through the tunnel.
	IPInfo func(ctx context.Context, c Conn) (ip, country string, latency time.Duration, err error)
	// Guard closes the internet (on) for the time a kill switch must hold
	// and no tunnel does it, and opens it again (nil: not supported).
	Guard func(on bool, s store.Settings) error
	// Online reports whether the computer has a network at all (nil:
	// assume it has).
	Online func() bool

	// op is held while the connection is being replaced or ended.
	op sync.Mutex
	// pub keeps status reports in order; it is taken before mu.
	pub sync.Mutex

	mu      sync.Mutex
	status  Status
	cancel  context.CancelFunc
	done    chan struct{}
	conn    Conn
	active  *session // nil when it ended
	session int
	guarded bool
	quota   map[string]string // profileID -> last quota notification ("80"/"100") + period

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

// update changes the status and reports it, unless fn returns false.
func (m *Manager) update(fn func(*Status) bool) {
	m.pub.Lock()
	defer m.pub.Unlock()
	m.mu.Lock()
	if !fn(&m.status) {
		m.mu.Unlock()
		return
	}
	m.status.Blocked = m.guarded && m.status.State != StateConnected
	st := m.status
	m.mu.Unlock()
	if m.OnStatus != nil {
		m.OnStatus(st)
	}
}

// setStatus is update for a session that may have ended.
func (m *Manager) setStatus(sess int, fn func(*Status)) {
	m.update(func(s *Status) bool {
		if sess != m.session {
			return false
		}
		fn(s)
		return true
	})
}

func (m *Manager) failed(sess int, profileID string, err error) {
	m.mu.Lock()
	current := sess == m.session
	m.mu.Unlock()
	if current && m.OnFailed != nil {
		go m.OnFailed(sess, profileID, err)
	}
}

func (m *Manager) notify(kind string, data map[string]any) {
	if m.OnNotify != nil {
		m.OnNotify(kind, data)
	}
}

func (m *Manager) online() bool { return m.Online == nil || m.Online() }

// ActiveProfileID returns the profile being connected or connected, or "".
func (m *Manager) ActiveProfileID() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.status.State == StateDisconnected || m.status.State == StateError {
		return ""
	}
	return m.status.ProfileID
}

// Session identifies the current connection or the lack of one: it changes
// with every Connect and Disconnect.
func (m *Manager) Session() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.session
}

// Connect switches to the given profile. It returns once the connection
// attempt has started; progress is reported through OnStatus.
func (m *Manager) Connect(profileID string) error {
	m.op.Lock()
	defer m.op.Unlock()
	return m.connect(profileID, 0)
}

// ConnectIf is Connect for a choice made some time ago, when the session
// was the given one: if anything changed since, it does nothing and
// returns ErrSuperseded.
func (m *Manager) ConnectIf(session int, profileID string) error {
	m.op.Lock()
	defer m.op.Unlock()
	if m.Session() != session {
		return ErrSuperseded
	}
	return m.connect(profileID, 0)
}

// AutoConnect is Connect at startup: it does not give up while the network
// is still coming up.
func (m *Manager) AutoConnect(profileID string) error {
	m.op.Lock()
	defer m.op.Unlock()
	return m.connect(profileID, autoPatience)
}

func (m *Manager) connect(profileID string, patience time.Duration) error {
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
	if !wantsGuard(settings) {
		m.setGuard(false, settings)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &session{
		m:        m,
		patience: patience,
		req: &Request{
			ProfileID: prof.ID,
			Name:      prof.Name,
			Parsed:    parsed,
			Secret:    sec,
			Settings:  settings,
			Logf:      m.Logf,
		},
	}
	done := make(chan struct{})
	m.update(func(st *Status) bool {
		m.session++
		s.id = m.session
		m.active = s
		m.cancel, m.done = cancel, done
		*st = Status{
			State:       StateConnecting,
			ProfileID:   prof.ID,
			ProfileName: prof.Name,
			Protocol:    string(prof.Protocol),
			Split:       settings.Split.Mode != store.SplitOff,
			KillSwitch:  settings.KillSwitch,
		}
		return true
	})

	_, _ = m.Store.Update(prof.ID, func(p *store.Profile) error { p.LastUsedAt = time.Now().UTC(); return nil })
	_, _ = m.Settings.Update(func(s *store.Settings) { s.LastProfileID = prof.ID })

	go func() {
		defer close(done)
		s.run(ctx)
	}()
	return nil
}

// stopCurrent cancels the active session and waits for it to finish.
func (m *Manager) stopCurrent() {
	m.mu.Lock()
	cancel, done := m.cancel, m.done
	m.cancel, m.done = nil, nil
	m.mu.Unlock()
	if cancel == nil {
		return
	}
	m.update(func(s *Status) bool {
		if s.State == StateDisconnected || s.State == StateError {
			return false
		}
		s.State = StateDisconnecting
		return true
	})
	cancel()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		m.logf("timed out waiting for the tunnel to stop")
	}
}

// Disconnect stops the active connection and opens the internet if the
// kill switch had closed it.
func (m *Manager) Disconnect() {
	m.op.Lock()
	defer m.op.Unlock()
	m.stopCurrent()
	m.setGuard(false, store.Settings{})
	m.update(func(s *Status) bool {
		m.session++
		m.active = nil
		*s = Status{State: StateDisconnected}
		return true
	})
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

// wantsGuard reports whether the settings ask for a kill switch. When only
// chosen programs use the VPN, the others are free to use the internet.
func wantsGuard(s store.Settings) bool {
	return s.KillSwitch && s.Split.Mode != store.SplitInclude
}

// setGuard turns the guard between tunnels on or off.
func (m *Manager) setGuard(on bool, s store.Settings) {
	if m.Guard == nil {
		return
	}
	m.update(func(st *Status) bool {
		if !on && !m.guarded {
			return false
		}
		if err := m.Guard(on, s); err != nil {
			m.logf("kill switch: %v", err)
			return false
		}
		if on == m.guarded {
			return false
		}
		m.guarded = on
		return true
	})
}

// SettingsChanged applies what can be changed without connecting again: the
// kill switch between tunnels and the split tunnel's rules. For anything
// else the caller connects again.
func (m *Manager) SettingsChanged(s store.Settings) {
	m.op.Lock()
	defer m.op.Unlock()
	m.mu.Lock()
	guard := m.guarded && wantsGuard(s)
	var req *Request
	if m.active != nil {
		// The next attempt of this session uses the new settings, too.
		r := *m.active.req
		r.Settings = s
		req, m.active.req = &r, &r
	}
	conn, state := m.conn, m.status.State
	m.mu.Unlock()
	if conn != nil && req != nil {
		if r, ok := conn.(interface{ SetRules(*Request) }); ok {
			r.SetRules(req)
		}
		guard = guard || state == StateConnected && wantsGuard(s) && conn.Snapshot().Full
	}
	m.setGuard(guard, s)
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
