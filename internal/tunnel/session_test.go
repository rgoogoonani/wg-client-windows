package tunnel

import (
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/stats"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
)

type fakeGuard struct {
	mu   sync.Mutex
	on   bool
	last store.Settings
	n    int
}

func (g *fakeGuard) set(on bool, s store.Settings) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.on, g.last = on, s
	g.n++
	return nil
}

func (g *fakeGuard) closed() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.on
}

func change(t *testing.T, m *Manager, fn func(*store.Settings)) store.Settings {
	t.Helper()
	s, err := m.Settings.Update(fn)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func connected(t *testing.T, m *Manager, d *fakeDriver, id string, n int32) *fakeConn {
	t.Helper()
	waitFor(t, "driver conn", func() bool { return d.calls.Load() == n && d.last() != nil })
	c := d.last()
	c.set(func(s *Snapshot) { s.Up, s.Full = true, true })
	waitFor(t, "connected", func() bool { return m.Status().State == StateConnected && m.Status().ProfileID == id })
	return c
}

// The kill switch has to hold when the tunnel is gone, not only while it is
// there: until the VPN is back, the user disconnects or turns it off.
func TestKillSwitchHoldsWithoutTunnel(t *testing.T) {
	m, d, r, id := setup(t)
	var g fakeGuard
	m.Guard = g.set
	change(t, m, func(s *store.Settings) { s.KillSwitch, s.AutoReconnect = true, false })
	if err := m.Connect(id); err != nil {
		t.Fatal(err)
	}
	c := connected(t, m, d, id, 1)
	if !g.closed() {
		t.Fatal("not guarded while connected")
	}
	if m.Status().Blocked {
		t.Fatal("blocked while connected")
	}
	c.fail(errors.New("adapter removed"))
	waitFor(t, "error", func() bool { return m.Status().State == StateError })
	if !g.closed() || !m.Status().Blocked {
		t.Fatalf("the internet is open after the tunnel died: %+v", m.Status())
	}
	waitFor(t, "notification", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return slices.Contains(r.notifies, NotifyDisconnected)
	})

	// Connecting elsewhere keeps it closed all the way.
	n := g.n
	if err := m.Connect(id); err != nil {
		t.Fatal(err)
	}
	if !m.Status().Blocked {
		t.Fatal("not blocked while connecting again")
	}
	connected(t, m, d, id, 2)
	if m.Status().Blocked || !g.closed() || g.n != n+1 {
		t.Fatalf("after reconnecting: blocked %v, guard %v, changes %d", m.Status().Blocked, g.closed(), g.n-n)
	}
	m.Disconnect()
	if g.closed() || m.Status().Blocked {
		t.Fatal("the internet stays closed after disconnecting")
	}
}

func TestKillSwitchFollowsSettings(t *testing.T) {
	m, d, _, id := setup(t)
	var g fakeGuard
	m.Guard = g.set
	change(t, m, func(s *store.Settings) { s.KillSwitch, s.AutoReconnect = true, false })
	m.Connect(id)
	connected(t, m, d, id, 1).fail(errors.New("gone"))
	waitFor(t, "blocked", func() bool { return m.Status().Blocked && m.Status().State == StateError })

	m.SettingsChanged(change(t, m, func(s *store.Settings) { s.AllowLAN = !s.AllowLAN }))
	if !g.closed() || g.last.AllowLAN != m.Settings.Get().AllowLAN {
		t.Fatal("a new LAN setting does not reach the guard")
	}
	m.SettingsChanged(change(t, m, func(s *store.Settings) { s.KillSwitch = false }))
	if g.closed() || m.Status().Blocked {
		t.Fatal("turning the kill switch off must open the internet")
	}

	// Only some programs through the VPN: the others need the internet.
	change(t, m, func(s *store.Settings) {
		s.KillSwitch = true
		s.Split = store.SplitTunnel{Mode: store.SplitInclude, Apps: []store.AppRule{{Kind: "name", Value: "game.exe"}}}
	})
	m.Connect(id)
	connected(t, m, d, id, 2)
	if g.closed() {
		t.Fatal("guarded although only some programs use the VPN")
	}
}

// A VPN that carries only some networks must not close the rest.
func TestKillSwitchNotForPartialTunnel(t *testing.T) {
	m, d, _, id := setup(t)
	var g fakeGuard
	m.Guard = g.set
	change(t, m, func(s *store.Settings) { s.KillSwitch = true })
	m.Connect(id)
	connected(t, m, d, id, 1)
	m.Connect(id)
	waitFor(t, "second conn", func() bool { return d.calls.Load() == 2 })
	d.last().set(func(s *Snapshot) { s.Up = true })
	waitFor(t, "connected", func() bool { return m.Status().State == StateConnected })
	if g.closed() {
		t.Fatal("guarded although the VPN carries only some networks")
	}
}

func TestConnectIfSuperseded(t *testing.T) {
	m, d, _, id := setup(t)
	d.errs = []error{Fatalf(CodeAuthFailed, "no")}
	failed := make(chan int, 1)
	m.OnFailed = func(sess int, _ string, _ error) { failed <- sess }
	m.Connect(id)
	sess := <-failed
	if sess != m.Session() {
		t.Fatalf("session %d, want %d", sess, m.Session())
	}
	// The user disconnected while another profile was being chosen.
	m.Disconnect()
	if err := m.ConnectIf(sess, id); !errors.Is(err, ErrSuperseded) {
		t.Fatalf("got %v", err)
	}
	if m.Status().State != StateDisconnected {
		t.Fatalf("connected against the user's will: %+v", m.Status())
	}
	if err := m.ConnectIf(m.Session(), id); err != nil {
		t.Fatal(err)
	}
}

// Without a network, no profile can connect: that must not use up the
// attempts (the computer is still starting up, or Wi-Fi is off).
func TestOfflineDoesNotUseUpAttempts(t *testing.T) {
	m, d, _, id := setup(t)
	var online atomic.Bool
	m.Online = online.Load
	for range 12 {
		d.errs = append(d.errs, Errorf(CodeResolveFailed, "dns"))
	}
	m.Connect(id)
	waitFor(t, "warning", func() bool { return m.Status().Warning == CodeNoNetwork })
	waitFor(t, "many attempts", func() bool { return d.calls.Load() >= 8 })
	if s := m.Status(); s.State != StateConnecting {
		t.Fatalf("gave up while offline: %+v", s)
	}
	online.Store(true)
	waitFor(t, "gives up once online", func() bool { return m.Status().State == StateError || d.last() != nil })
}

func TestAutoConnectIsPatient(t *testing.T) {
	m, d, _, id := setup(t)
	for range 9 {
		d.errs = append(d.errs, Errorf(CodeResolveFailed, "dns"))
	}
	if err := m.AutoConnect(id); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "connected after many attempts", func() bool { return d.last() != nil })
	if m.Status().State == StateError {
		t.Fatal("gave up")
	}
}

func quick(t *testing.T) {
	a, b, c := quietLimit, quietGrace, refreshInterval
	quietLimit, quietGrace, refreshInterval = 60*time.Millisecond, 60*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() { quietLimit, quietGrace, refreshInterval = a, b, c })
}

// A server that stops answering is noticed from the traffic, long before
// the keys expire.
func TestDeadServerIsNoticed(t *testing.T) {
	quick(t)
	m, d, r, id := setup(t)
	m.Connect(id)
	waitFor(t, "conn", func() bool { return d.last() != nil })
	c := d.last()
	c.set(func(s *Snapshot) { s.LastHandshake = time.Now(); s.Rx, s.Tx = 100, 100 })
	waitFor(t, "connected", func() bool { return m.Status().State == StateConnected })

	// Keepalives alone prove nothing.
	stop := time.Now().Add(250 * time.Millisecond)
	for time.Now().Before(stop) {
		c.set(func(s *Snapshot) { s.Tx += 32 })
		time.Sleep(15 * time.Millisecond)
	}
	if c.refreshed.Load() != 0 || m.Status().State != StateConnected {
		t.Fatalf("keepalives taken for a dead server: %+v", m.Status())
	}

	send := make(chan struct{})
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		for {
			select {
			case <-send:
				return
			case <-time.After(8 * time.Millisecond):
				c.set(func(s *Snapshot) { s.Tx += 600 })
			}
		}
	}()
	waitFor(t, "refresh", func() bool { return c.refreshed.Load() > 0 })
	waitFor(t, "reconnecting", func() bool { return m.Status().State == StateReconnecting })
	c.set(func(s *Snapshot) { s.Rx += 5000 })
	waitFor(t, "connected again", func() bool { return m.Status().State == StateConnected })
	close(send)
	<-sent
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Contains(r.notifies, NotifyReconnected) {
		t.Fatalf("notifies = %v", r.notifies)
	}
}

// An idle tunnel lets its keys expire. The first data after that asks for new
// ones, and only a request without an answer means the server is gone.
func TestIdleTunnelIsNotLost(t *testing.T) {
	quick(t)
	quietGrace = 200 * time.Millisecond
	m, d, r, id := setup(t)
	m.Connect(id)
	waitFor(t, "conn", func() bool { return d.last() != nil })
	c := d.last()
	c.set(func(s *Snapshot) { s.LastHandshake = time.Now(); s.Rx, s.Tx = 100, 100 })
	waitFor(t, "connected", func() bool { return m.Status().State == StateConnected })
	lost := func() bool { return m.Status().State != StateConnected || c.refreshed.Load() != 0 }

	c.set(func(s *Snapshot) { s.Tx += 32 }) // the keepalive that ends a conversation
	time.Sleep(50 * time.Millisecond)
	c.set(func(s *Snapshot) { s.LastHandshake = time.Now().Add(-10 * time.Minute) })
	for end := time.Now().Add(300 * time.Millisecond); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if lost() {
			t.Fatalf("an idle tunnel counts as lost: %+v", m.Status())
		}
	}
	c.set(func(s *Snapshot) { s.Tx += 148 })
	time.Sleep(50 * time.Millisecond) // the way to the server and back
	if lost() {
		t.Fatalf("lost before the server could answer: %+v", m.Status())
	}
	c.set(func(s *Snapshot) { s.Rx += 92; s.LastHandshake = time.Now() })
	time.Sleep(300 * time.Millisecond)
	r.mu.Lock()
	again := slices.Contains(r.notifies, NotifyReconnected)
	r.mu.Unlock()
	if lost() || again {
		t.Fatalf("lost although the server answered: %+v", m.Status())
	}

	// Something arrives, but never new keys.
	c.set(func(s *Snapshot) { s.LastHandshake = time.Now().Add(-10 * time.Minute) })
	waitFor(t, "reconnecting", func() bool {
		c.set(func(s *Snapshot) { s.Tx += 148; s.Rx += 148 })
		return m.Status().State == StateReconnecting && c.refreshed.Load() > 0
	})
}

// OpenVPN retries by itself; pushing it would start it over each time.
func TestSelfHealingIsLeftAlone(t *testing.T) {
	quick(t)
	m, d, _, id := setup(t)
	m.Connect(id)
	waitFor(t, "conn", func() bool { return d.last() != nil })
	c := d.last()
	c.set(func(s *Snapshot) { s.SelfHealing = true })
	waitFor(t, "warning", func() bool { return m.Status().Warning == CodeNoHandshake })
	time.Sleep(250 * time.Millisecond)
	if n := c.refreshed.Load(); n != 0 {
		t.Fatalf("refreshed %d times while connecting", n)
	}
}

func TestOfflineWhileConnected(t *testing.T) {
	old := onlineEvery
	onlineEvery = 0
	t.Cleanup(func() { onlineEvery = old })
	m, d, _, id := setup(t)
	var online atomic.Bool
	online.Store(true)
	m.Online = online.Load
	m.Connect(id)
	waitFor(t, "conn", func() bool { return d.last() != nil })
	c := d.last()
	c.set(func(s *Snapshot) { s.LastHandshake = time.Now() })
	waitFor(t, "connected", func() bool { return m.Status().State == StateConnected })
	online.Store(false)
	waitFor(t, "offline", func() bool {
		s := m.Status()
		return s.State == StateReconnecting && s.Warning == CodeNoNetwork
	})
	online.Store(true)
	waitFor(t, "back", func() bool { return m.Status().State == StateConnected && c.refreshed.Load() == 1 })
}

func TestUsageAccounting(t *testing.T) {
	m, d, _, id := setup(t)
	m.Connect(id)
	c := connected(t, m, d, id, 1)
	c.set(func(s *Snapshot) { s.Rx, s.Tx = 1000, 100 })
	waitFor(t, "counted", func() bool { return m.Status().Rx == 1000 })
	// A connection without totals for a moment must not be counted again.
	c.set(func(s *Snapshot) { s.Rx, s.Tx = 0, 0 })
	time.Sleep(40 * time.Millisecond)
	c.set(func(s *Snapshot) { s.Rx, s.Tx = 1000, 100 })
	time.Sleep(40 * time.Millisecond)
	if u := m.Stats.TotalUsage(id); u != (stats.Counter{Rx: 1000, Tx: 100}) {
		t.Fatalf("usage = %+v", u)
	}
	// What arrives right before the end counts as well, and the session's
	// total goes on over a reconnect.
	c.set(func(s *Snapshot) { s.Rx = 1500 })
	c.fail(errors.New("dropped"))
	waitFor(t, "second conn", func() bool { return d.calls.Load() == 2 && d.last() != c })
	c2 := d.last()
	c2.set(func(s *Snapshot) { s.Up, s.Rx = true, 7 })
	waitFor(t, "session total", func() bool { return m.Status().Rx == 1507 })
	c2.set(func(s *Snapshot) { s.Rx = 57 })
	m.Disconnect()
	if u := m.Stats.TotalUsage(id); u.Rx != 1557 {
		t.Fatalf("usage = %+v", u)
	}
}
