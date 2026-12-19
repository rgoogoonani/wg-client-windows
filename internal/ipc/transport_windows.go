//go:build windows

package ipc

import (
	"context"
	"fmt"
	"hash/fnv"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
)

// PipeSDDL lets SYSTEM and Administrators fully control the pipe and lets
// interactive and authenticated users connect, so the unelevated UI can
// talk to the service.
const PipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)(A;;GRGW;;;AU)"

// LocalAddress is the address of a development or test service whose data
// lives in dir: a named pipe derived from the folder (Windows has no
// sockets in folders that go-winio can serve).
func LocalAddress(dir string) string {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	h := fnv.New64a()
	h.Write([]byte(strings.ToLower(dir)))
	return fmt.Sprintf(`\\.\pipe\GreenPingClient\dev-%016x`, h.Sum64())
}

// Listen opens the service pipe.
func Listen(name string) (net.Listener, error) {
	return winio.ListenPipe(name, &winio.PipeConfig{
		SecurityDescriptor: PipeSDDL,
		InputBufferSize:    64 << 10,
		OutputBufferSize:   64 << 10,
	})
}

// Dialer returns a dial function for NewClient.
func Dialer(name string) func(ctx context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		if _, ok := ctx.Deadline(); !ok {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
		}
		return winio.DialPipeContext(ctx, name)
	}
}
