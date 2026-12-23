//go:build windows

package service

import (
	"errors"
	"fmt"
	"net/netip"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
	"github.com/rgoogoonani/wg-client-windows/internal/winnet"
)

// defaultGateway returns the router of the physical network.
func defaultGateway() (netip.Addr, error) {
	gw, _, _, err := winnet.DefaultGateway4()
	if err == nil && gw.IsUnspecified() {
		err = errors.New("this connection has no router") // PPPoE, mobile
	}
	return gw, err
}

// networkAvailable reports whether the computer has a network: a default
// route other than a VPN's.
func networkAvailable() bool {
	if _, _, _, err := winnet.DefaultGateway4(); err == nil {
		return true
	}
	index, _, err := winnet.DefaultInterface(windows.AF_INET6)
	return err == nil && index != 0
}

func physicalNetwork() string {
	gw, local, index, err := winnet.DefaultGateway4()
	if err != nil {
		return ""
	}
	return fmt.Sprint(gw, local, index)
}

// bypassProber measures over the physical network even while a full tunnel
// is up: ICMP is sourced from the physical address (strong host model) and
// TCP/UDP sockets are pinned to the physical interface.
func bypassProber() gameping.Prober {
	_, local, index, err := winnet.DefaultGateway4()
	if err != nil {
		return gameping.DirectProber{}
	}
	return gameping.DirectProber{
		LocalAddr: local,
		Control: func(network, address string, c syscall.RawConn) error {
			var serr error
			err := c.Control(func(fd uintptr) {
				serr = winnet.SetUnicastInterface(windows.Handle(fd), winipcfg.AddressFamily(windows.AF_INET), index)
			})
			if err != nil {
				return err
			}
			return serr
		},
	}
}
