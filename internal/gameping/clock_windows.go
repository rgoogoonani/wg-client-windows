package gameping

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Go's monotonic clock on Windows advances with the system timer tick
// (up to 15.6 ms), far too coarse for pings; round trips are timed with
// the performance counter instead.
var (
	kernel32    = windows.NewLazySystemDLL("kernel32.dll")
	procQPC     = kernel32.NewProc("QueryPerformanceCounter")
	procQPF     = kernel32.NewProc("QueryPerformanceFrequency")
	counterFreq = func() int64 {
		var f int64
		_, _, _ = procQPF.Call(uintptr(unsafe.Pointer(&f)))
		return f
	}()
)

func counter() int64 {
	var c int64
	_, _, _ = procQPC.Call(uintptr(unsafe.Pointer(&c)))
	return c
}

// stopwatch times one round trip.
type stopwatch struct {
	start int64
	wall  time.Time // fallback without a performance counter
}

func startWatch() stopwatch {
	if counterFreq <= 0 {
		return stopwatch{wall: time.Now()}
	}
	return stopwatch{start: counter()}
}

func (s stopwatch) elapsed() time.Duration {
	if counterFreq <= 0 {
		return time.Since(s.wall)
	}
	d := counter() - s.start
	return time.Duration(d/counterFreq)*time.Second + time.Duration(d%counterFreq)*time.Second/time.Duration(counterFreq)
}
