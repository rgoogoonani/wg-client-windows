package gameping

import (
	"testing"
	"time"
)

func TestPreciseRTT(t *testing.T) {
	for _, c := range []struct {
		ms   uint32
		el   time.Duration
		want time.Duration
	}{
		{0, 300 * time.Microsecond, 300 * time.Microsecond},
		{12, 12400 * time.Microsecond, 12400 * time.Microsecond},
		{12, 15 * time.Millisecond, 12 * time.Millisecond}, // the call took longer: trust Windows
		{12, 11 * time.Millisecond, 12 * time.Millisecond},
	} {
		if got := preciseRTT(c.ms, c.el); got != c.want {
			t.Errorf("preciseRTT(%d, %v) = %v, want %v", c.ms, c.el, got, c.want)
		}
	}
}
