//go:build !windows

package service

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"strings"

	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
)

// defaultGateway reads the IPv4 default route (Linux).
func defaultGateway() (netip.Addr, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return netip.Addr{}, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 || fields[1] != "00000000" {
			continue
		}
		b, err := hex.DecodeString(fields[2])
		if err != nil || len(b) != 4 {
			continue
		}
		var a [4]byte
		binary.BigEndian.PutUint32(a[:], binary.LittleEndian.Uint32(b))
		if gw := netip.AddrFrom4(a); !gw.IsUnspecified() {
			return gw, nil
		}
	}
	return netip.Addr{}, errors.New("no default gateway")
}

// networkAvailable reports whether the computer has a network. Tests and
// the development service assume it.
func networkAvailable() bool { return true }

func physicalNetwork() string {
	gw, _ := defaultGateway()
	return gw.String()
}

// bypassProber measures over the normal network (the development driver
// does not route the system through the tunnel).
func bypassProber() gameping.Prober { return gameping.DirectProber{} }
