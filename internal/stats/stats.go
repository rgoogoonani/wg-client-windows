// Package stats records data usage per profile (and per application when
// split tunnelling is active) and answers chart queries.
//
// Usage is kept at three resolutions: per minute for the last 48 hours, per
// hour for the last 120 days and per day forever. Buckets are aligned to the
// local time zone so that charts line up with the user's clock even in time
// zones with half hour offsets such as Iran (UTC+3:30).
package stats

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/store"
)

// Counter is a pair of byte counts.
type Counter struct {
	Rx uint64 `json:"rx"`
	Tx uint64 `json:"tx"`
}

func (c *Counter) add(o Counter) { c.Rx += o.Rx; c.Tx += o.Tx }

// Total returns Rx + Tx.
func (c Counter) Total() uint64 { return c.Rx + c.Tx }

const (
	keepMinutes = 48 * time.Hour
	keepHours   = 120 * 24 * time.Hour
	keepAppDays = 120
)

type profileData struct {
	Version int                           `json:"v"`
	Minutes map[int64]*Counter            `json:"minutes"`
	Hours   map[int64]*Counter            `json:"hours"`
	Days    map[int64]*Counter            `json:"days"`
	Apps    map[int64]map[string]*Counter `json:"apps"`
	Total   Counter                       `json:"total"`
	dirty   bool
}

func newProfileData() *profileData {
	return &profileData{
		Version: 1,
		Minutes: map[int64]*Counter{},
		Hours:   map[int64]*Counter{},
		Days:    map[int64]*Counter{},
		Apps:    map[int64]map[string]*Counter{},
	}
}

// Recorder accumulates usage and persists it to disk.
type Recorder struct {
	dir string
	loc *time.Location
	now func() time.Time

	// disk is held while files are written or deleted; it is taken
	// before mu.
	disk sync.Mutex

	mu       sync.Mutex
	profiles map[string]*profileData
}

var validID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// NewRecorder creates a recorder storing files in dir.
func NewRecorder(dir string) (*Recorder, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	r := &Recorder{dir: dir, loc: time.Local, now: time.Now, profiles: map[string]*profileData{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		if filepath.Ext(name) != ".json" {
			continue
		}
		id := name[:len(name)-5]
		if !validID.MatchString(id) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		pd := newProfileData()
		if json.Unmarshal(b, pd) != nil {
			// Keep what is left of it: new numbers would overwrite it.
			_ = os.Rename(filepath.Join(dir, name), filepath.Join(dir, name+".corrupt"))
		} else {
			if pd.Minutes == nil {
				pd.Minutes = map[int64]*Counter{}
			}
			if pd.Hours == nil {
				pd.Hours = map[int64]*Counter{}
			}
			if pd.Days == nil {
				pd.Days = map[int64]*Counter{}
			}
			if pd.Apps == nil {
				pd.Apps = map[int64]map[string]*Counter{}
			}
			r.profiles[id] = pd
		}
	}
	return r, nil
}

// SetClock overrides the clock and time zone (tests).
func (r *Recorder) SetClock(now func() time.Time, loc *time.Location) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.now, r.loc = now, loc
}

func (r *Recorder) minuteStart(t time.Time) time.Time {
	t = t.In(r.loc)
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), 0, 0, r.loc)
}
func (r *Recorder) hourStart(t time.Time) time.Time {
	t = t.In(r.loc)
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, r.loc)
}
func (r *Recorder) dayStart(t time.Time) time.Time {
	t = t.In(r.loc)
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, r.loc)
}

func bump[K comparable](m map[K]*Counter, k K, c Counter) {
	if cur, ok := m[k]; ok {
		cur.add(c)
	} else {
		cc := c
		m[k] = &cc
	}
}

func (r *Recorder) data(id string) *profileData {
	pd, ok := r.profiles[id]
	if !ok {
		pd = newProfileData()
		r.profiles[id] = pd
	}
	return pd
}

// Add records traffic for a profile at the current time.
func (r *Recorder) Add(profileID string, c Counter) {
	if c.Rx == 0 && c.Tx == 0 || !validID.MatchString(profileID) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	pd := r.data(profileID)
	bump(pd.Minutes, r.minuteStart(now).Unix(), c)
	bump(pd.Hours, r.hourStart(now).Unix(), c)
	bump(pd.Days, r.dayStart(now).Unix(), c)
	pd.Total.add(c)
	pd.dirty = true
}

// AddApp records traffic of one application (split tunnel engine) for the
// current day. app is the executable name, e.g. "Discord.exe".
func (r *Recorder) AddApp(profileID, app string, c Counter) {
	if c.Rx == 0 && c.Tx == 0 || app == "" || !validID.MatchString(profileID) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	pd := r.data(profileID)
	day := r.dayStart(r.now()).Unix()
	m, ok := pd.Apps[day]
	if !ok {
		m = map[string]*Counter{}
		pd.Apps[day] = m
	}
	bump(m, app, c)
	pd.dirty = true
}

func (r *Recorder) pruneLocked(pd *profileData) {
	now := r.now()
	minCut := now.Add(-keepMinutes).Unix()
	for k := range pd.Minutes {
		if k < minCut {
			delete(pd.Minutes, k)
		}
	}
	hourCut := now.Add(-keepHours).Unix()
	for k := range pd.Hours {
		if k < hourCut {
			delete(pd.Hours, k)
		}
	}
	appCut := r.dayStart(now).AddDate(0, 0, -keepAppDays).Unix()
	for k := range pd.Apps {
		if k < appCut {
			delete(pd.Apps, k)
		}
	}
}

// Flush writes changed profiles to disk.
func (r *Recorder) Flush() error {
	r.disk.Lock()
	defer r.disk.Unlock()
	r.mu.Lock()
	type job struct {
		id string
		b  []byte
	}
	var jobs []job
	for id, pd := range r.profiles {
		if !pd.dirty {
			continue
		}
		r.pruneLocked(pd)
		b, err := json.Marshal(pd)
		if err != nil {
			continue
		}
		pd.dirty = false
		jobs = append(jobs, job{id, b})
	}
	r.mu.Unlock()
	var firstErr error
	for _, j := range jobs {
		err := store.WriteFileAtomic(filepath.Join(r.dir, j.id+".json"), j.b, 0o600)
		if err == nil {
			continue
		}
		r.mu.Lock()
		if pd := r.profiles[j.id]; pd != nil {
			pd.dirty = true // try again next time
		}
		r.mu.Unlock()
		if firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Delete forgets all usage of a profile.
func (r *Recorder) Delete(profileID string) error {
	if !validID.MatchString(profileID) {
		return errors.New("invalid id")
	}
	r.disk.Lock()
	defer r.disk.Unlock()
	r.mu.Lock()
	delete(r.profiles, profileID)
	r.mu.Unlock()
	err := os.Remove(filepath.Join(r.dir, profileID+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Point is one chart sample.
type Point struct {
	T  int64  `json:"t"` // bucket start, unix seconds
	Rx uint64 `json:"rx"`
	Tx uint64 `json:"tx"`
}

// Range identifiers for Series.
const (
	RangeHour  = "1h"  // 60 points, one per minute
	RangeDay   = "24h" // 48 points, one per 30 minutes
	RangeWeek  = "7d"  // 168 points, one per hour
	RangeMonth = "30d" // 30 points, one per day
	RangeYear  = "12m" // 12 points, one per month
)

// Series returns usage over a range. profileID "" sums all profiles.
// Missing buckets are returned as zeros so charts have a stable x axis.
func (r *Recorder) Series(profileID, rng string) ([]Point, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var pds []*profileData
	if profileID == "" {
		for _, pd := range r.profiles {
			pds = append(pds, pd)
		}
	} else if pd, ok := r.profiles[profileID]; ok {
		pds = []*profileData{pd}
	}
	now := r.now()
	sum := func(sel func(*profileData) map[int64]*Counter, from, to int64) Counter {
		var c Counter
		for _, pd := range pds {
			for k, v := range sel(pd) {
				if k >= from && k < to {
					c.add(*v)
				}
			}
		}
		return c
	}
	minutes := func(pd *profileData) map[int64]*Counter { return pd.Minutes }
	hours := func(pd *profileData) map[int64]*Counter { return pd.Hours }
	days := func(pd *profileData) map[int64]*Counter { return pd.Days }

	var pts []Point
	switch rng {
	case RangeHour:
		end := r.minuteStart(now)
		for i := 59; i >= 0; i-- {
			s := end.Add(-time.Duration(i) * time.Minute)
			c := sum(minutes, s.Unix(), s.Add(time.Minute).Unix())
			pts = append(pts, Point{s.Unix(), c.Rx, c.Tx})
		}
	case RangeDay:
		// 30 minute buckets aligned to local half hours.
		t := r.minuteStart(now)
		end := t.Add(-time.Duration(t.Minute()%30) * time.Minute)
		for i := 47; i >= 0; i-- {
			s := end.Add(-time.Duration(i) * 30 * time.Minute)
			c := sum(minutes, s.Unix(), s.Add(30*time.Minute).Unix())
			pts = append(pts, Point{s.Unix(), c.Rx, c.Tx})
		}
	case RangeWeek:
		end := r.hourStart(now)
		for i := 167; i >= 0; i-- {
			s := end.Add(-time.Duration(i) * time.Hour)
			c := sum(hours, s.Unix(), s.Add(time.Hour).Unix())
			pts = append(pts, Point{s.Unix(), c.Rx, c.Tx})
		}
	case RangeMonth:
		end := r.dayStart(now)
		for i := 29; i >= 0; i-- {
			s := end.AddDate(0, 0, -i)
			c := sum(days, s.Unix(), s.AddDate(0, 0, 1).Unix())
			pts = append(pts, Point{s.Unix(), c.Rx, c.Tx})
		}
	case RangeYear:
		t := now.In(r.loc)
		end := time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, r.loc)
		for i := 11; i >= 0; i-- {
			s := end.AddDate(0, -i, 0)
			c := sum(days, s.Unix(), s.AddDate(0, 1, 0).Unix())
			pts = append(pts, Point{s.Unix(), c.Rx, c.Tx})
		}
	default:
		return nil, errors.New("unknown range")
	}
	return pts, nil
}

// Summary holds headline numbers for a profile.
type Summary struct {
	Today     Counter `json:"today"`
	Yesterday Counter `json:"yesterday"`
	Week      Counter `json:"week"`  // last 7 days including today
	Month     Counter `json:"month"` // current calendar month
	Total     Counter `json:"total"`
}

// Summary returns headline usage numbers. profileID "" sums all profiles.
func (r *Recorder) Summary(profileID string) Summary {
	r.mu.Lock()
	defer r.mu.Unlock()
	var s Summary
	today := r.dayStart(r.now())
	y, m, _ := today.Date()
	monthStart := time.Date(y, m, 1, 0, 0, 0, 0, r.loc).Unix()
	weekStart := today.AddDate(0, 0, -6).Unix()
	yesterday := today.AddDate(0, 0, -1).Unix()
	for id, pd := range r.profiles {
		if profileID != "" && id != profileID {
			continue
		}
		s.Total.add(pd.Total)
		for k, v := range pd.Days {
			switch {
			case k == today.Unix():
				s.Today.add(*v)
			case k == yesterday:
				s.Yesterday.add(*v)
			}
			if k >= weekStart {
				s.Week.add(*v)
			}
			if k >= monthStart {
				s.Month.add(*v)
			}
		}
	}
	return s
}

// UsageSince sums the usage of a profile since the given time (day
// granularity: the day containing since is included in full).
func (r *Recorder) UsageSince(profileID string, since time.Time) Counter {
	r.mu.Lock()
	defer r.mu.Unlock()
	var c Counter
	pd, ok := r.profiles[profileID]
	if !ok {
		return c
	}
	from := r.dayStart(since).Unix()
	for k, v := range pd.Days {
		if k >= from {
			c.add(*v)
		}
	}
	return c
}

// TotalUsage returns all-time usage of a profile.
func (r *Recorder) TotalUsage(profileID string) Counter {
	r.mu.Lock()
	defer r.mu.Unlock()
	if pd, ok := r.profiles[profileID]; ok {
		return pd.Total
	}
	return Counter{}
}

// QuotaPeriodStart returns the start of the current monthly quota period
// for a reset day (1..28).
func (r *Recorder) QuotaPeriodStart(resetDay int) time.Time {
	if resetDay < 1 || resetDay > 28 {
		resetDay = 1
	}
	r.mu.Lock()
	now := r.now().In(r.loc)
	loc := r.loc
	r.mu.Unlock()
	start := time.Date(now.Year(), now.Month(), resetDay, 0, 0, 0, 0, loc)
	if now.Before(start) {
		start = start.AddDate(0, -1, 0)
	}
	return start
}

// AppUsage is the usage of one application.
type AppUsage struct {
	App string `json:"app"`
	Counter
}

// Apps returns per-application usage over the last n days (1 = today),
// sorted by total usage. profileID "" sums all profiles.
func (r *Recorder) Apps(profileID string, days int) []AppUsage {
	if days < 1 {
		days = 1
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	from := r.dayStart(r.now()).AddDate(0, 0, -(days - 1)).Unix()
	agg := map[string]*Counter{}
	for id, pd := range r.profiles {
		if profileID != "" && id != profileID {
			continue
		}
		for day, apps := range pd.Apps {
			if day < from {
				continue
			}
			for app, c := range apps {
				if cur, ok := agg[app]; ok {
					cur.add(*c)
				} else {
					cc := *c
					agg[app] = &cc
				}
			}
		}
	}
	out := make([]AppUsage, 0, len(agg))
	for app, c := range agg {
		out = append(out, AppUsage{App: app, Counter: *c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Total() != out[j].Total() {
			return out[i].Total() > out[j].Total()
		}
		return out[i].App < out[j].App
	})
	return out
}
