package main

// windowSize is the size of the main window at first and at least.
type windowSize struct{ width, height, minWidth, minHeight int }

// fitWindow makes the window smaller where the screen has no room for it,
// such as a laptop with 1366x768 pixels or a scaled display. The window has
// its own title bar, so one that is too large cannot be moved or closed.
func fitWindow(screenWidth, screenHeight int) windowSize {
	s := windowSize{width: 1180, height: 760, minWidth: 900, minHeight: 620}
	if screenWidth > 0 && screenHeight > 0 {
		s.width, s.height = min(s.width, screenWidth), min(s.height, screenHeight)
		s.minWidth, s.minHeight = min(s.minWidth, s.width), min(s.minHeight, s.height)
	}
	return s
}
