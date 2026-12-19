//go:build !linux && !windows

package ovpn

import "syscall"

// bindToTunnel relies on the source address alone here.
func bindToTunnel(UpInfo, Platform, string, syscall.RawConn) error { return nil }
