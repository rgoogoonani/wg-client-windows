package main

import "testing"

func TestFitWindow(t *testing.T) {
	for _, c := range []struct {
		width, height int
		want          windowSize
	}{
		{1920, 1032, windowSize{1180, 760, 900, 620}},
		{1366, 728, windowSize{1180, 728, 900, 620}},
		{1092, 576, windowSize{1092, 576, 900, 576}}, // 1366x768 at 125%
		{853, 455, windowSize{853, 455, 853, 455}},   // 1280x720 at 150%
		{0, 0, windowSize{1180, 760, 900, 620}},
	} {
		if got := fitWindow(c.width, c.height); got != c.want {
			t.Errorf("%dx%d: %+v, want %+v", c.width, c.height, got, c.want)
		}
	}
}
