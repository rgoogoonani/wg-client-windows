package ovpn

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// bindToTunnel pins a socket to the tunnel device (used by tests on
// Linux; the client itself runs on Windows).
func bindToTunnel(info UpInfo, _ Platform, _ string, rc syscall.RawConn) error {
	if info.Dev == "" {
		return errors.New("the tunnel is not up")
	}
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = unix.BindToDevice(int(fd), info.Dev) }); err != nil {
		return err
	}
	return serr
}
