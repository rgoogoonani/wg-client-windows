// Package gameping measures how well a connection reaches game servers. It
// sends ICMP echo requests and, where ICMP is blocked, measures TCP connect
// time instead, through a VPN tunnel or directly.
//
// The ranking rule is shared with the Android app: a UDP echo beacon result
// (when the target has one) or else an ICMP result is used when at least 3
// of 5 probes are answered, otherwise the median of 3 TCP connects. Score =
// median + 2*jitter + 10*loss%; a region scores as its best target.
package gameping

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Prober sends probes over one path (a tunnel or the direct connection).
type Prober interface {
	// Resolve returns the addresses of host (DNS through the same path).
	Resolve(ctx context.Context, host string) ([]netip.Addr, error)
	// Ping sends one ICMP echo request and returns the round trip time.
	Ping(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, error)
	// Connect measures one TCP connect (handshake) to ap. When the host
	// refuses the connection it returns the elapsed time together with the
	// error (see IsRefused).
	Connect(ctx context.Context, ap netip.AddrPort, timeout time.Duration) (time.Duration, error)
	// UDPEcho sends one datagram to an echo beacon and waits for any reply.
	UDPEcho(ctx context.Context, ap netip.AddrPort, timeout time.Duration) (time.Duration, error)
}

// Method tells how a result was measured.
type Method string

const (
	MethodUDP  Method = "udp"
	MethodICMP Method = "icmp"
	MethodTCP  Method = "tcp"
)

// Grade is a coarse quality label shared with the Android app.
type Grade string

const (
	GradeExcellent Grade = "excellent"
	GradeGood      Grade = "good"
	GradeFair      Grade = "fair"
	GradePoor      Grade = "poor"
	GradeNone      Grade = "unreachable"
)

// Result is the outcome of measuring one target (or the best target of a
// region).
type Result struct {
	OK     bool   `json:"ok"`
	Method Method `json:"method,omitempty"`
	Host   string `json:"host,omitempty"`
	IP     string `json:"ip,omitempty"`
	Port   int    `json:"port,omitempty"`
	// TCPRefused marks TCP results measured from connection resets.
	TCPRefused bool    `json:"tcpRefused,omitempty"`
	Ms         float64 `json:"ms"`
	JitterMs   float64 `json:"jitterMs"`
	LossPct    float64 `json:"lossPct"`
	Sent       int     `json:"sent"`
	Received   int     `json:"received"`
	// Samples are the round trip times in ms; lost probes are -1.
	Samples []float64 `json:"samples,omitempty"`
	Score   float64   `json:"score"`
	Grade   Grade     `json:"grade"`
	Error   string    `json:"error,omitempty"`
}

// Options tune measurements.
type Options struct {
	ICMPCount      int
	ICMPMinReplies int
	ICMPInterval   time.Duration
	ICMPTimeout    time.Duration
	TCPCount       int
	TCPTimeout     time.Duration
	// MaxTargets bounds how many targets of a region are measured.
	MaxTargets int
}

// DefaultOptions follow the rule agreed with the Android app.
var DefaultOptions = Options{
	ICMPCount:      5,
	ICMPMinReplies: 3,
	ICMPInterval:   200 * time.Millisecond,
	ICMPTimeout:    2 * time.Second,
	TCPCount:       3,
	TCPTimeout:     3 * time.Second,
	MaxTargets:     4,
}

func (o Options) withDefaults() Options {
	d := DefaultOptions
	if o.ICMPCount > 0 {
		d.ICMPCount = o.ICMPCount
	}
	if o.ICMPMinReplies > 0 {
		d.ICMPMinReplies = o.ICMPMinReplies
	}
	if o.ICMPInterval > 0 {
		d.ICMPInterval = o.ICMPInterval
	}
	if o.ICMPTimeout > 0 {
		d.ICMPTimeout = o.ICMPTimeout
	}
	if o.TCPCount > 0 {
		d.TCPCount = o.TCPCount
	}
	if o.TCPTimeout > 0 {
		d.TCPTimeout = o.TCPTimeout
	}
	if o.MaxTargets > 0 {
		d.MaxTargets = o.MaxTargets
	}
	return d
}

func ms(d time.Duration) float64 { return math.Round(float64(d)/float64(time.Millisecond)*10) / 10 }

// summarize fills Ms, JitterMs, LossPct, Score and Grade from Samples.
func (r *Result) summarize() {
	var ok []float64
	for _, s := range r.Samples {
		if s >= 0 {
			ok = append(ok, s)
		}
	}
	r.Sent = len(r.Samples)
	r.Received = len(ok)
	if r.Sent > 0 {
		r.LossPct = math.Round(float64(r.Sent-r.Received)/float64(r.Sent)*1000) / 10
	}
	if len(ok) == 0 {
		r.OK = false
		r.Ms, r.JitterMs = 0, 0
		r.Grade = GradeNone
		r.Score = 0
		return
	}
	r.OK = true
	r.Ms = median(ok)
	r.JitterMs = jitter(ok)
	r.Score = Score(r.Ms, r.JitterMs, r.LossPct)
	r.Grade = GradeFor(r.Ms, r.JitterMs, r.LossPct)
}

// Score ranks results; lower is better.
func Score(medianMs, jitterMs, lossPct float64) float64 {
	return math.Round((medianMs+2*jitterMs+10*lossPct)*10) / 10
}

// GradeFor converts measurements to a grade.
func GradeFor(medianMs, jitterMs, lossPct float64) Grade {
	order := []Grade{GradeExcellent, GradeGood, GradeFair, GradePoor}
	i := 3
	switch {
	case medianMs < 60 && lossPct == 0 && jitterMs < 10:
		i = 0
	case medianMs < 120:
		i = 1
	case medianMs < 200:
		i = 2
	}
	if lossPct > 5 && i < 3 {
		i++
	}
	// A connection that loses a fifth of its packets is unusable.
	if lossPct >= 20 {
		i = 3
	}
	return order[i]
}

func median(v []float64) float64 {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return math.Round((s[n/2-1]+s[n/2])/2*10) / 10
}

// jitter is the mean absolute difference between consecutive samples.
func jitter(v []float64) float64 {
	if len(v) < 2 {
		return 0
	}
	var sum float64
	for i := 1; i < len(v); i++ {
		sum += math.Abs(v[i] - v[i-1])
	}
	return math.Round(sum/float64(len(v)-1)*10) / 10
}

// Better reports whether a ranks before b.
func Better(a, b Result) bool {
	if a.OK != b.OK {
		return a.OK
	}
	if !a.OK {
		return false
	}
	if a.Score != b.Score {
		return a.Score < b.Score
	}
	if a.JitterMs != b.JitterMs {
		return a.JitterMs < b.JitterMs
	}
	return a.LossPct < b.LossPct
}

// ErrUnreachable is reported when neither ICMP nor TCP got an answer.
var ErrUnreachable = errors.New("no answer from the server")

func pickAddr(addrs []netip.Addr) netip.Addr {
	for _, a := range addrs {
		if a.Is4() || a.Is4In6() {
			return a.Unmap()
		}
	}
	if len(addrs) > 0 {
		return addrs[0]
	}
	return netip.Addr{}
}

// MeasureTarget probes one target following the shared rule: a UDP echo
// beacon when the target has one, then ICMP, each used when at least
// ICMPMinReplies of ICMPCount probes are answered; otherwise the median of
// TCPCount connects (a refused connection is a valid round trip); otherwise
// the best partial result.
func MeasureTarget(ctx context.Context, p Prober, t Target, o Options) Result {
	o = o.withDefaults()
	res := Result{Host: t.Host, Grade: GradeNone}
	ip, err := netip.ParseAddr(t.Host)
	if err != nil {
		// One lost DNS packet should not make a server unreachable: try
		// the lookup twice.
		var addrs []netip.Addr
		var rerr error
		for try := 0; try < 2 && ctx.Err() == nil; try++ {
			rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			addrs, rerr = p.Resolve(rctx, t.Host)
			cancel()
			if rerr == nil && len(addrs) > 0 {
				break
			}
		}
		if rerr == nil && ctx.Err() != nil && len(addrs) == 0 {
			rerr = ctx.Err()
		}
		if rerr != nil || len(addrs) == 0 {
			if rerr == nil {
				rerr = errors.New("no addresses")
			}
			res.Error = fmt.Sprintf("cannot resolve %s: %v", t.Host, rerr)
			return res
		}
		ip = pickAddr(addrs)
	}
	res.IP = ip.String()

	var partial []Result
	if t.UDPEcho > 0 && t.UDPEcho < 65536 {
		ap := netip.AddrPortFrom(ip, uint16(t.UDPEcho))
		r := series(ctx, res, MethodUDP, o.ICMPCount, o.ICMPInterval, func() (time.Duration, error) {
			return p.UDPEcho(ctx, ap, o.ICMPTimeout)
		})
		r.Port = t.UDPEcho
		if r.Received >= o.ICMPMinReplies {
			return r
		}
		partial = append(partial, r)
	}
	if t.ICMP {
		r := series(ctx, res, MethodICMP, o.ICMPCount, o.ICMPInterval, func() (time.Duration, error) {
			return p.Ping(ctx, ip, o.ICMPTimeout)
		})
		if r.Received >= o.ICMPMinReplies {
			return r
		}
		partial = append(partial, r)
	}
	var lastErr error
	for _, port := range t.TCPPorts {
		if port <= 0 || port > 65535 || ctx.Err() != nil {
			continue
		}
		r := res
		r.Method = MethodTCP
		r.Port = port
		ap := netip.AddrPortFrom(ip, uint16(port))
		for i := 0; i < o.TCPCount && ctx.Err() == nil; i++ {
			rtt, err := p.Connect(ctx, ap, o.TCPTimeout)
			if err != nil && IsRefused(err) && rtt > 0 {
				r.TCPRefused = true
				err = nil
			}
			if err != nil {
				lastErr = err
				r.Samples = append(r.Samples, -1)
				// An unreachable port will not get better.
				if i == 0 && !isTimeout(err) {
					break
				}
				continue
			}
			r.Samples = append(r.Samples, ms(rtt))
		}
		r.summarize()
		if r.OK {
			return r
		}
	}
	best := Result{}
	for _, r := range partial {
		if r.OK && (!best.OK || Better(r, best)) {
			best = r
		}
	}
	if best.OK {
		return best
	}
	res.Error = ErrUnreachable.Error()
	if lastErr != nil && !isTimeout(lastErr) {
		res.Error += ": " + lastErr.Error()
	}
	if len(partial) > 0 {
		r := partial[len(partial)-1]
		r.Error = res.Error
		return r
	}
	return res
}

// series runs count probes spaced by interval.
func series(ctx context.Context, base Result, m Method, count int, interval time.Duration, probe func() (time.Duration, error)) Result {
	r := base
	r.Method = m
	for i := 0; i < count && ctx.Err() == nil; i++ {
		start := time.Now()
		rtt, err := probe()
		if err != nil {
			r.Samples = append(r.Samples, -1)
		} else {
			r.Samples = append(r.Samples, ms(rtt))
		}
		if i < count-1 {
			if wait := interval - time.Since(start); wait > 0 {
				select {
				case <-ctx.Done():
				case <-time.After(wait):
				}
			}
		}
	}
	r.summarize()
	return r
}

// IsRefused reports whether a TCP connect failed because the host answered
// with a reset (the port is closed but the round trip is still valid).
func IsRefused(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) || isOSRefused(err) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "connection was refused")
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var t interface{ Timeout() bool }
	return errors.As(err, &t) && t.Timeout()
}

// MeasureRegion measures up to MaxTargets targets of a region concurrently
// and returns the best result.
func MeasureRegion(ctx context.Context, p Prober, r Region, o Options) Result {
	o = o.withDefaults()
	targets := r.Targets
	if len(targets) > o.MaxTargets {
		targets = targets[:o.MaxTargets]
	}
	if len(targets) == 0 {
		return Result{Grade: GradeNone, Error: "this region has no servers"}
	}
	results := make([]Result, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t Target) {
			defer wg.Done()
			results[i] = MeasureTarget(ctx, p, t, o)
		}(i, t)
	}
	wg.Wait()
	best := results[0]
	for _, r := range results[1:] {
		if Better(r, best) {
			best = r
		}
	}
	return best
}

// Sort orders results best first (stable).
func Sort[T any](items []T, res func(T) Result) {
	sort.SliceStable(items, func(i, j int) bool { return Better(res(items[i]), res(items[j])) })
}
