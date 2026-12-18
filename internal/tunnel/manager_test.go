package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/stats"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
)

type fakeConn struct {
	mu        sync.Mutex
	snap      Snapshot
	done      chan struct{}
	err       error
	closed    atomic.Bool
	refreshed atomic.Int32
}

func newFakeConn() *fakeConn { return &fakeConn{done: make(chan struct{})} }

func (c *fakeConn) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snap
}
func (c *fakeConn) set(fn func(*Snapshot)) { c.mu.Lock(); fn(&c.snap); c.mu.Unlock() }
func (c *fakeConn) Done() <-chan struct{}  { return c.done }
func (c *fakeConn) Err() error             { return c.err }
func (c *fakeConn) Refresh() error         { c.refreshed.Add(1); return nil }
func (c *fakeConn) DialContext(ctx context.Context, n, a string) (net.Conn, error) {
	return nil, errors.New("no")
}
func (c *fakeConn) Close() error { c.closed.Store(true); return nil }
func (c *fakeConn) fail(err error) {
	c.err = err
	close(c.done)
}

type fakeDriver struct {
	mu    sync.Mutex
	conns []*fakeConn
	errs  []error // returned in order before succeeding
	calls atomic.Int32
}

func (d *fakeDriver) Connect(ctx context.Context, req *Request) (Conn, error) {
	d.calls.Add(1)
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.errs) > 0 {
		e := d.errs[0]
		d.errs = d.errs[1:]
		return nil, e
	}
	c := newFakeConn()
	d.conns = append(d.conns, c)
	return c, nil
}

func (d *fakeDriver) last() *fakeConn {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.conns) == 0 {
		return nil
	}
	return d.conns[len(d.conns)-1]
}

type recorder struct {
	mu       sync.Mutex
	states   []State
	notifies []string
}

func (r *recorder) status(s Status) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n := len(r.states); n == 0 || r.states[n-1] != s.State {
		r.states = append(r.states, s.State)
	}
}
func (r *recorder) notify(k string, _ map[string]any) {
	r.mu.Lock()
	r.notifies = append(r.notifies, k)
	r.mu.Unlock()
}

func setup(t *testing.T) (*Manager, *fakeDriver, *recorder, string) {
	t.Helper()
	tickInterval = 10 * time.Millisecond
	noHandshakeWarning = 50 * time.Millisecond
	backoffSteps = []time.Duration{10 * time.Millisecond}
	quotaInterval = 20 * time.Millisecond
	dir := t.TempDir()
	st, _ := store.Open(dir, nil)
	ss, _ := store.OpenSettings(dir)
	rec, _ := stats.NewRecorder(dir + "/stats")
	var k1, k2 [32]byte
	rand.Read(k1[:])
	rand.Read(k2[:])
	parsed, err := config.Parse("[Interface]\nPrivateKey = "+base64.StdEncoding.EncodeToString(k1[:])+"\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = "+base64.StdEncoding.EncodeToString(k2[:])+"\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:1\n", nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.Add("Test", parsed)
	if err != nil {
		t.Fatal(err)
	}
	q := &store.Quota{LimitBytes: 1000, Period: "total"}
	st.Update(p.ID, func(pp *store.Profile) error { pp.Quota = q; return nil })
	d := &fakeDriver{}
	r := &recorder{}
	m := &Manager{Store: st, Settings: ss, Stats: rec, Driver: d, OnStatus: r.status, OnNotify: r.notify, Logf: t.Logf}
	m.Start()
	t.Cleanup(m.Close)
	return m, d, r, p.ID
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestManagerHandshakeLifecycle(t *testing.T) {
	m, d, r, id := setup(t)
	if err := m.Connect(id); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "driver conn", func() bool { return d.last() != nil })
	c := d.last()
	waitFor(t, "no handshake warning", func() bool { return m.Status().Warning == CodeNoHandshake })
	if m.Status().State != StateConnecting {
		t.Fatalf("state = %s", m.Status().State)
	}
	c.set(func(s *Snapshot) { s.LastHandshake = time.Now(); s.Rx, s.Tx = 600, 500 })
	waitFor(t, "connected", func() bool { return m.Status().State == StateConnected })
	waitFor(t, "session bytes", func() bool { return m.Status().Rx == 600 })
	if m.Status().Since.IsZero() || m.Status().Warning != "" {
		t.Fatalf("status = %+v", m.Status())
	}
	// Usage is recorded and the quota (1000 bytes) triggers a notification.
	waitFor(t, "quota notify", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, n := range r.notifies {
			if n == NotifyQuota100 {
				return true
			}
		}
		return false
	})
	if got := m.Stats.TotalUsage(id).Total(); got != 1100 {
		t.Fatalf("recorded = %d", got)
	}
	m.Disconnect()
	if !c.closed.Load() {
		t.Fatal("conn not closed")
	}
	if m.Status().State != StateDisconnected {
		t.Fatalf("state after disconnect = %s", m.Status().State)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.notifies[0] != NotifyConnected {
		t.Fatalf("notifies = %v", r.notifies)
	}
}

func TestManagerReconnectsAfterDrop(t *testing.T) {
	m, d, r, id := setup(t)
	m.Connect(id)
	waitFor(t, "conn", func() bool { return d.last() != nil })
	first := d.last()
	first.set(func(s *Snapshot) { s.Up = true })
	waitFor(t, "connected", func() bool { return m.Status().State == StateConnected })
	first.fail(errors.New("process crashed"))
	waitFor(t, "second conn", func() bool { return d.calls.Load() == 2 })
	second := d.last()
	second.set(func(s *Snapshot) { s.Up = true })
	waitFor(t, "reconnected notify", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return len(r.notifies) >= 2 && r.notifies[len(r.notifies)-1] == NotifyReconnected
	})
	if !first.closed.Load() {
		t.Fatal("dead conn not closed")
	}
	r.mu.Lock()
	sawReconnecting := false
	for _, s := range r.states {
		if s == StateReconnecting {
			sawReconnecting = true
		}
	}
	r.mu.Unlock()
	if !sawReconnecting {
		t.Fatal("reconnecting state not reported")
	}
}

func TestManagerFatalErrorStops(t *testing.T) {
	m, d, _, id := setup(t)
	d.errs = []error{Fatalf(CodeAuthFailed, "bad password")}
	m.Connect(id)
	waitFor(t, "error state", func() bool { return m.Status().State == StateError })
	if m.Status().ErrorCode != CodeAuthFailed || d.calls.Load() != 1 {
		t.Fatalf("status = %+v calls=%d", m.Status(), d.calls.Load())
	}
}

func TestManagerRetriesTransientErrors(t *testing.T) {
	m, d, _, id := setup(t)
	d.errs = []error{Errorf(CodeResolveFailed, "dns"), Errorf(CodeResolveFailed, "dns")}
	m.Connect(id)
	waitFor(t, "third attempt succeeds", func() bool { return d.calls.Load() == 3 && d.last() != nil })
	d.last().set(func(s *Snapshot) { s.Up = true })
	waitFor(t, "connected", func() bool { return m.Status().State == StateConnected })
}

func TestManagerSwitchProfile(t *testing.T) {
	m, d, _, id := setup(t)
	m.Connect(id)
	waitFor(t, "conn", func() bool { return d.last() != nil })
	first := d.last()
	m.Connect(id) // reconnect same profile: old conn must be closed first
	waitFor(t, "second", func() bool { return d.calls.Load() == 2 })
	if !first.closed.Load() {
		t.Fatal("previous connection not closed when switching")
	}
}
