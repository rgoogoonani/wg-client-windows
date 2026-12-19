//go:build !windows

package gameping

import "time"

// stopwatch times one round trip (see clock_windows.go).
type stopwatch struct{ start time.Time }

func startWatch() stopwatch { return stopwatch{time.Now()} }

func (s stopwatch) elapsed() time.Duration { return time.Since(s.start) }
