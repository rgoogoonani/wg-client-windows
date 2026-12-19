package gameping

import "time"

// Stopwatch times a round trip with sub-millisecond precision on every
// platform (Go's own clock is coarse on Windows, see clock_windows.go).
type Stopwatch struct{ w stopwatch }

// StartStopwatch starts timing.
func StartStopwatch() Stopwatch { return Stopwatch{startWatch()} }

// Elapsed returns the time since the stopwatch started.
func (s Stopwatch) Elapsed() time.Duration { return s.w.elapsed() }
