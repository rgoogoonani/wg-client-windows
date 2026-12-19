//go:build !windows

package ipc

import (
	"context"
	"net"
	"os"
)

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
