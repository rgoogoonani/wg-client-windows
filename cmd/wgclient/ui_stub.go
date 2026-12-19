//go:build !windows

package main

import "errors"

// runUI starts the desktop app (replaced by the Wails UI).
var runUI = func() error { return errors.New("the desktop UI is not built into this binary") }
