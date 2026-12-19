package gameping

import (
	"testing"
	"time"
)

func TestStopwatchResolution(t *testing.T) {
	// Back-to-back readings must not round to a timer tick.
	w := startWatch()
	if el := w.elapsed(); el < 0 || el >= time.Millisecond {
		t.Fatalf("immediate reading %v", el)
	}
	time.Sleep(3 * time.Millisecond)
	if el := w.elapsed(); el < 3*time.Millisecond || el > time.Second {
		t.Fatalf("after 3 ms: %v", el)
	}
}
