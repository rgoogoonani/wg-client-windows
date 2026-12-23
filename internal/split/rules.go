// Package split routes traffic per application and per destination. A
// capture adapter takes the system's default route; every TCP connection
// and UDP flow that reaches it is terminated in a user space network stack
// and re-dialed either through the VPN or directly over the physical
// network, depending on the program that opened it and where it goes.
package split

import (
	"bufio"
	"bytes"
	_ "embed"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/store"
)

// Route is the path chosen for a flow.
type Route int

const (
	RouteVPN Route = iota
	RouteDirect
)

func (r Route) String() string {
	if r == RouteDirect {
		return "direct"
	}
	return "vpn"
}

// App identifies the program that owns a flow.
type App struct {
	PID  uint32
	Path string // full image path (may be empty)
	Name string // lower case file name, e.g. "discord.exe"
}

// AppFromPath builds an App from an image path.
func AppFromPath(pid uint32, path string) App {
	base := path
	if i := strings.LastIndexAny(path, `\/`); i >= 0 {
		base = path[i+1:]
	}
	return App{PID: pid, Path: path, Name: strings.ToLower(base)}
}

// PrefixSet answers "is this address inside any of these prefixes" with a
// binary search over merged ranges.
type PrefixSet struct {
	v4 []rng4
	v6 []rng6
}

type rng4 struct{ lo, hi uint32 }
type rng6 struct{ lo, hi [16]byte }

// NewPrefixSet builds a set.
func NewPrefixSet(prefixes []netip.Prefix) *PrefixSet {
	s := &PrefixSet{}
	for _, p := range prefixes {
		p = p.Masked()
		if p.Addr().Is4() {
			lo := be32(p.Addr().As4())
			span := uint32(0)
			if p.Bits() < 32 {
				span = (uint32(1) << (32 - p.Bits())) - 1
			}
			s.v4 = append(s.v4, rng4{lo, lo + span})
		} else {
			lo := p.Addr().As16()
			hi := lo
			for i := p.Bits(); i < 128; i++ {
				hi[i/8] |= 1 << (7 - i%8)
			}
			s.v6 = append(s.v6, rng6{lo, hi})
		}
	}
	sort.Slice(s.v4, func(i, j int) bool { return s.v4[i].lo < s.v4[j].lo })
	sort.Slice(s.v6, func(i, j int) bool { return bytes.Compare(s.v6[i].lo[:], s.v6[j].lo[:]) < 0 })
	// Merge overlaps so the search can stop at one candidate.
	m4 := s.v4[:0]
	for _, r := range s.v4 {
		if n := len(m4); n > 0 && r.lo <= m4[n-1].hi+1 && m4[n-1].hi != ^uint32(0) {
			if r.hi > m4[n-1].hi {
				m4[n-1].hi = r.hi
			}
			continue
		}
		m4 = append(m4, r)
	}
	s.v4 = m4
	return s
}

func be32(b [4]byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// Contains reports whether a is in the set.
func (s *PrefixSet) Contains(a netip.Addr) bool {
	if s == nil {
		return false
	}
	a = a.Unmap()
	if a.Is4() {
		v := be32(a.As4())
		i := sort.Search(len(s.v4), func(i int) bool { return s.v4[i].lo > v })
		return i > 0 && v <= s.v4[i-1].hi
	}
	b := a.As16()
	for _, r := range s.v6 {
		if bytes.Compare(b[:], r.lo[:]) >= 0 && bytes.Compare(b[:], r.hi[:]) <= 0 {
			return true
		}
	}
	return false
}

// Len returns the number of ranges.
func (s *PrefixSet) Len() int { return len(s.v4) + len(s.v6) }

// ParsePrefixList reads one CIDR per line ('#' comments allowed).
func ParsePrefixList(b []byte) []netip.Prefix {
	var out []netip.Prefix
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if p, err := netip.ParsePrefix(line); err == nil {
			out = append(out, p)
		}
	}
	return out
}

//go:embed iran-ips.txt
var iranBundled []byte

var (
	iranOnce sync.Once
	iranSet  *PrefixSet
)

// IranBundled returns the bundled Iranian address ranges.
func IranBundled() *PrefixSet {
	iranOnce.Do(func() { iranSet = NewPrefixSet(ParsePrefixList(iranBundled)) })
	return iranSet
}

var iranCurrent atomic.Pointer[PrefixSet]

// Iran returns the Iranian ranges in use (downloaded or bundled).
func Iran() *PrefixSet {
	if s := iranCurrent.Load(); s != nil {
		return s
	}
	return IranBundled()
}

// SetIran installs a newer list of Iranian ranges. Lists that are clearly
// truncated (fewer than 500 ranges) are refused.
func SetIran(b []byte) (int, error) {
	s := NewPrefixSet(ParsePrefixList(b))
	if s.Len() < 500 {
		return 0, fmt.Errorf("the Iran IP list has only %d ranges", s.Len())
	}
	iranCurrent.Store(s)
	return s.Len(), nil
}

// Rules decide the route of each flow.
type Rules struct {
	Mode string // store.SplitOff / SplitInclude / SplitExclude
	// Apps are the selected programs.
	Apps []store.AppRule
	// Iran, when set, sends these destinations directly.
	Iran *PrefixSet
	// IranDomains sends addresses learned from .ir lookups directly.
	IranDomains bool
	// Reach returns what the VPN carries (a config with limited
	// AllowedIPs); everything else goes directly. Nil: all addresses.
	Reach func() *PrefixSet
	// SelfPID and SelfPaths are never routed through the VPN: they carry
	// VPN connections themselves.
	SelfPID   uint32
	SelfPaths []string
}

// Programs that update themselves live in a folder named after their
// version (Discord\app-1.0.9200, WindowsApps\Name_1.2.3.0_x64__id), so a
// rule for one version has to match the next one too.
var versionFolder = regexp.MustCompile(`([\\/])(?:app-\d+(?:\.\d+)+(?:-[^\\/]+)?|([^\\/_]+_)\d+(?:\.\d+){3}(_[^\\/]+))([\\/])`)

// programPath is a program or folder path in the form rules compare.
func programPath(path string) string {
	p := strings.TrimRight(strings.ToLower(filepath.Clean(path)), `\/`)
	if !strings.Contains(p, "app-") && !strings.Contains(p, "_") {
		return p // most programs
	}
	return strings.TrimRight(versionFolder.ReplaceAllString(p+`\`, "$1$2*$3$4"), `\/`)
}

// Matches reports whether app is one of the selected programs.
func (r *Rules) Matches(app App) bool {
	path := programPath(app.Path)
	for _, a := range r.Apps {
		v := strings.ToLower(a.Value)
		switch a.Kind {
		case "name":
			if app.Name == v {
				return true
			}
		case "exe":
			if app.Path != "" && path == programPath(a.Value) {
				return true
			}
		case "folder":
			dir := programPath(a.Value)
			if app.Path != "" && len(path) > len(dir) && strings.HasPrefix(path, dir) && strings.ContainsRune(`\/`, rune(path[len(dir)])) {
				return true
			}
		}
	}
	return false
}

func (r *Rules) self(app App) bool {
	if r.SelfPID != 0 && app.PID == r.SelfPID {
		return true
	}
	for _, p := range r.SelfPaths {
		if app.Path != "" && strings.EqualFold(filepath.Clean(p), filepath.Clean(app.Path)) {
			return true
		}
	}
	return false
}

// Decide picks the route. known is false when the owner could not be found.
func (r *Rules) Decide(app App, known bool, dst netip.Addr, learned *DomainSet) Route {
	if known && r.self(app) {
		return RouteDirect
	}
	if r.IranDomains && learned.Contains(dst) {
		return RouteDirect
	}
	if r.Iran.Contains(dst) {
		return RouteDirect
	}
	if r.Reach != nil {
		if reach := r.Reach(); reach != nil && !reach.Contains(dst) {
			return RouteDirect
		}
	}
	switch r.Mode {
	case store.SplitInclude:
		if known && r.Matches(app) {
			return RouteVPN
		}
		return RouteDirect
	case store.SplitExclude:
		if known && r.Matches(app) {
			return RouteDirect
		}
		return RouteVPN
	}
	return RouteVPN
}

// DomainSet remembers addresses answered for bypassed domains.
type DomainSet struct {
	mu   sync.Mutex
	addr map[netip.Addr]time.Time
}

// Add records a with a lifetime.
func (d *DomainSet) Add(a netip.Addr, ttl time.Duration) {
	if ttl < time.Minute {
		ttl = time.Minute
	}
	if ttl > time.Hour {
		ttl = time.Hour
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.addr == nil {
		d.addr = map[netip.Addr]time.Time{}
	}
	d.addr[a.Unmap()] = time.Now().Add(ttl)
	if len(d.addr) > 20000 {
		now := time.Now()
		for k, v := range d.addr {
			if now.After(v) {
				delete(d.addr, k)
			}
		}
	}
}

// Contains reports whether a was learned and has not expired.
func (d *DomainSet) Contains(a netip.Addr) bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	exp, ok := d.addr[a.Unmap()]
	return ok && time.Now().Before(exp)
}
