//go:build !windows

package ipc

import (
	"context"
	"net"
	"os"
	"path/filepath"
)

// LocalAddress is the address of a development or test service whose data
// lives in dir: a unix socket inside it.
func LocalAddress(dir string) string { return filepath.Join(dir, "wgclient.sock") }

// Listen opens a unix socket (development and tests on non-Windows).
func Listen(name string) (net.Listener, error) {
	_ = os.Remove(name)
	ln, err := net.Listen("unix", name)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(name, 0o660)
	return ln, nil
}

// Dialer returns a dial function for NewClient.
func Dialer(name string) func(ctx context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", name)
	}
}
