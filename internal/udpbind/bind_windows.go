package udpbind

import (
	"errors"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn/winrio"
	"golang.org/x/sys/windows"
)

// steady hides one habit of Windows: when a server's port is closed (it
// restarts, for example), the "port unreachable" answers come back as
// errors of the next receives. The WireGuard device takes those for a
// broken socket and stops receiving after ten of them, for good, and an
// AmneziaWG handshake with its junk packets causes that many in seconds.
type steady struct{ conn.Bind }

func newBind() conn.Bind {
	if !winrio.Initialize() {
		return steady{conn.NewStdNetBind()}
	}
	return steady{new(ringBind)}
}

func (s steady) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, port, err := s.Bind.Open(port)
	for i, fn := range fns {
		fns[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			for {
				n, err := fn(packets, sizes, eps)
				if err != nil && unreachable(err) {
					continue
				}
				return n, err
			}
		}
	}
	return fns, port, err
}

// unreachable reports errors about a packet sent earlier.
func unreachable(err error) bool {
	for _, e := range []windows.Errno{
		windows.WSAECONNRESET, windows.WSAENETRESET, windows.WSAECONNREFUSED, windows.WSAEHOSTUNREACH, windows.WSAENETUNREACH,
		windows.ERROR_PORT_UNREACHABLE, windows.ERROR_HOST_UNREACHABLE, windows.ERROR_NETWORK_UNREACHABLE,
	} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

var _ conn.BindSocketToInterface = steady{}

func (s steady) BindSocketToInterface4(index uint32, blackhole bool) error {
	if b, ok := s.Bind.(conn.BindSocketToInterface); ok {
		return b.BindSocketToInterface4(index, blackhole)
	}
	return nil
}

func (s steady) BindSocketToInterface6(index uint32, blackhole bool) error {
	if b, ok := s.Bind.(conn.BindSocketToInterface); ok {
		return b.BindSocketToInterface6(index, blackhole)
	}
	return nil
}
