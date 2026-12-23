package stats

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func tehran(t *testing.T) *time.Location {
	loc, err := time.LoadLocation("Asia/Tehran")
	if err != nil {
		// Fixed zone fallback if tzdata is missing.
		loc = time.FixedZone("IRST", 3*3600+1800)
	}
	return loc
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func TestSeriesAlignmentAndTotals(t *testing.T) {
	loc := tehran(t)
	r, err := NewRecorder(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{time.Date(2026, 12, 18, 10, 14, 30, 0, loc)}
	r.SetClock(c.now, loc)

	r.Add("p1", Counter{Rx: 1000, Tx: 100})
	c.t = c.t.Add(time.Minute)
	r.Add("p1", Counter{Rx: 500, Tx: 50})
	r.Add("p2", Counter{Rx: 7, Tx: 3})

	pts, err := r.Series("p1", RangeHour)
	if err != nil {
		t.Fatal(err)
	}
	if len(pts) != 60 {
		t.Fatalf("points = %d", len(pts))
	}
	last := pts[59]
	if time.Unix(last.T, 0).In(loc).Minute() != 15 || last.Rx != 500 {
		t.Fatalf("last minute bucket = %+v (%v)", last, time.Unix(last.T, 0).In(loc))
	}
	if pts[58].Rx != 1000 {
		t.Fatalf("previous minute = %+v", pts[58])
	}

	day, _ := r.Series("p1", RangeDay)
	if len(day) != 48 {
		t.Fatalf("day points = %d", len(day))
	}
	lt := time.Unix(day[47].T, 0).In(loc)
	if lt.Minute() != 0 || lt.Hour() != 10 || day[47].Rx != 1500 {
		t.Fatalf("30-min bucket not aligned to local time: %v %+v", lt, day[47])
	}

	week, _ := r.Series("p1", RangeWeek)
	if lt := time.Unix(week[167].T, 0).In(loc); lt.Minute() != 0 || week[167].Rx != 1500 {
		t.Fatalf("hour bucket must start at :00 local even in +3:30, got %v", lt)
	}
	month, _ := r.Series("", RangeMonth)
	if month[29].Rx != 1507 {
		t.Fatalf("all profiles sum = %+v", month[29])
	}
	year, _ := r.Series("p1", RangeYear)
	if len(year) != 12 || year[11].Tx != 150 {
		t.Fatalf("year = %+v", year[11])
	}
	if _, err := r.Series("p1", "bogus"); err == nil {
		t.Fatal("expected error for unknown range")
	}

	s := r.Summary("p1")
	if s.Today.Rx != 1500 || s.Month.Tx != 150 || s.Total.Total() != 1650 {
		t.Fatalf("summary = %+v", s)
	}
	// Next day: today resets, yesterday holds the old value.
	c.t = c.t.Add(24 * time.Hour)
	s = r.Summary("p1")
	if s.Today.Total() != 0 || s.Yesterday.Rx != 1500 || s.Week.Rx != 1500 {
		t.Fatalf("summary next day = %+v", s)
	}
}

func TestPersistenceAndPrune(t *testing.T) {
	loc := tehran(t)
	dir := t.TempDir()
	r, _ := NewRecorder(dir)
	c := &clock{time.Date(2026, 1, 1, 0, 0, 0, 0, loc)}
	r.SetClock(c.now, loc)
	r.Add("old", Counter{Rx: 1})
	r.AddApp("old", "Discord.exe", Counter{Rx: 9})
	c.t = c.t.AddDate(0, 6, 0) // half a year later
	r.Add("old", Counter{Rx: 2})
	r.AddApp("old", "Discord.exe", Counter{Tx: 4})
	r.AddApp("old", "game.exe", Counter{Rx: 40})
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}

	r2, err := NewRecorder(dir)
	if err != nil {
		t.Fatal(err)
	}
	r2.SetClock(c.now, loc)
	pd := r2.profiles["old"]
	if pd == nil {
		t.Fatal("not reloaded")
	}
	if len(pd.Minutes) != 1 || len(pd.Hours) != 1 || len(pd.Days) != 2 {
		t.Fatalf("prune: minutes=%d hours=%d days=%d", len(pd.Minutes), len(pd.Hours), len(pd.Days))
	}
	if pd.Total.Rx != 3 {
		t.Fatalf("total = %+v", pd.Total)
	}
	apps := r2.Apps("old", 30)
	if len(apps) != 2 || apps[0].App != "game.exe" || apps[1].Tx != 4 || apps[1].Rx != 0 {
		t.Fatalf("apps = %+v", apps)
	}
	if err := r2.Delete("old"); err != nil {
		t.Fatal(err)
	}
	if r2.TotalUsage("old").Total() != 0 {
		t.Fatal("delete failed")
	}
}

func TestQuotaPeriod(t *testing.T) {
	loc := tehran(t)
	r, _ := NewRecorder(t.TempDir())
	c := &clock{time.Date(2026, 3, 5, 12, 0, 0, 0, loc)}
	r.SetClock(c.now, loc)
	if got := r.QuotaPeriodStart(10); !got.Equal(time.Date(2026, 2, 10, 0, 0, 0, 0, loc)) {
		t.Fatalf("period start = %v", got)
	}
	if got := r.QuotaPeriodStart(5); !got.Equal(time.Date(2026, 3, 5, 0, 0, 0, 0, loc)) {
		t.Fatalf("period start = %v", got)
	}
	r.Add("q", Counter{Rx: 10})
	c.t = c.t.AddDate(0, 0, 3)
	r.Add("q", Counter{Rx: 5})
	if got := r.UsageSince("q", r.QuotaPeriodStart(6)); got.Rx != 5 {
		t.Fatalf("usage since = %+v", got)
	}
}

func TestInvalidIDsIgnored(t *testing.T) {
	r, _ := NewRecorder(t.TempDir())
	r.Add("../../evil", Counter{Rx: 1})
	if len(r.profiles) != 0 {
		t.Fatal("invalid id accepted")
	}
}

// Flushes from several places at once must not mix up the files, and a
// deleted profile must not come back.
func TestConcurrentFlushAndDelete(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRecorder(dir)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				r.Add("a", Counter{Rx: 1})
				r.Add("gone", Counter{Rx: 1})
				if err := r.Flush(); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	if err := r.Delete("gone"); err != nil {
		t.Fatal(err)
	}
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	r2, err := NewRecorder(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := r2.TotalUsage("a").Rx; got != 200 {
		t.Errorf("a = %d", got)
	}
	if got := r2.TotalUsage("gone").Rx; got != 0 {
		t.Errorf("deleted profile came back with %d", got)
	}
}

func TestDamagedFileIsKept(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte(`{"v":1,"tot`), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := NewRecorder(dir)
	if err != nil {
		t.Fatal(err)
	}
	r.Add("a", Counter{Rx: 1})
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "a.json.corrupt")); err != nil || !strings.HasPrefix(string(b), `{"v":1`) {
		t.Fatalf("%q %v", b, err)
	}
}
