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
	// Windows wakes sleepers by its own timer, which can run a little
	// ahead of the performance counter; only ask for the right order.
	time.Sleep(3 * time.Millisecond)
	if el := w.elapsed(); el < 2*time.Millisecond || el > time.Second {
		t.Fatalf("after 3 ms: %v", el)
	}
}
