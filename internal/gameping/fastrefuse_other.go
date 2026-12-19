//go:build !windows

package gameping

import "syscall"

// fastRefuse is only needed on Windows (see fastrefuse_windows.go).
var fastRefuse func(network, address string, c syscall.RawConn) error
