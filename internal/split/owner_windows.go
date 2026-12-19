//go:build windows

package split

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modiphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modiphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = modiphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	tcpTableOwnerPIDAll = 5
	udpTableOwnerPID    = 1
)

// WindowsOwner finds socket owners with the IP helper tables.
type WindowsOwner struct {
	mu    sync.Mutex
	paths map[uint32]pathEntry
}

type pathEntry struct {
	path string
	at   time.Time
}

// NewWindowsOwner creates an owner lookup.
func NewWindowsOwner() *WindowsOwner { return &WindowsOwner{paths: map[uint32]pathEntry{}} }

func table(proc *windows.LazyProc, class uintptr) []byte {
	size := uint32(64 << 10)
	for i := 0; i < 4; i++ {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, class, 0)
		if r == 0 {
			return buf[:size]
		}
		if r != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			return nil
		}
		size += 16 << 10
	}
	return nil
}

func portOf(v uint32) uint16 { return uint16(v>>8&0xff) | uint16(v&0xff)<<8 }

func addrOf4(v uint32) netip.Addr {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

// pidFor scans a table for the socket bound to local.
func pidFor(network string, local netip.AddrPort) (uint32, bool) {
	var (
		buf     []byte
		rowSize int
		pidOff  int
	)
	if network == "tcp" {
		buf, rowSize, pidOff = table(procGetExtendedTcpTable, tcpTableOwnerPIDAll), 24, 20
	} else {
		buf, rowSize, pidOff = table(procGetExtendedUdpTable, udpTableOwnerPID), 12, 8
	}
	if len(buf) < 4 {
		return 0, false
	}
	n := int(binary.LittleEndian.Uint32(buf))
	addrOff, portOff := 4, 8
	if network == "tcp" {
		addrOff, portOff = 4, 8 // after dwState
	} else {
		addrOff, portOff = 0, 4
	}
	var wildcard uint32
	found := false
	for i := 0; i < n; i++ {
		row := buf[4+i*rowSize:]
		if len(row) < rowSize {
			break
		}
		if portOf(binary.LittleEndian.Uint32(row[portOff:])) != local.Port() {
			continue
		}
		pid := binary.LittleEndian.Uint32(row[pidOff:])
		a := addrOf4(binary.LittleEndian.Uint32(row[addrOff:]))
		if a == local.Addr() {
			return pid, true
		}
		if a.IsUnspecified() && !found {
			wildcard, found = pid, true
		}
	}
	return wildcard, found
}

// Lookup implements Owner.
func (o *WindowsOwner) Lookup(network string, local netip.AddrPort) (App, bool) {
	if !local.Addr().Is4() {
		return App{}, false
	}
	pid, ok := pidFor(network, local)
	if !ok {
		// The table can lag behind the first packet by a moment.
		time.Sleep(15 * time.Millisecond)
		if pid, ok = pidFor(network, local); !ok {
			return App{}, false
		}
	}
	return AppFromPath(pid, o.path(pid)), true
}

func (o *WindowsOwner) path(pid uint32) string {
	o.mu.Lock()
	e, ok := o.paths[pid]
	o.mu.Unlock()
	if ok && time.Since(e.at) < 30*time.Second {
		return e.path
	}
	path := ""
	switch pid {
	case 0:
		path = "Idle"
	case 4:
		path = "System"
	default:
		if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid); err == nil {
			buf := make([]uint16, windows.MAX_LONG_PATH)
			size := uint32(len(buf))
			if windows.QueryFullProcessImageName(h, 0, &buf[0], &size) == nil {
				path = windows.UTF16ToString(buf[:size])
			}
			windows.CloseHandle(h)
		}
	}
	o.mu.Lock()
	if len(o.paths) > 4096 {
		o.paths = map[uint32]pathEntry{}
	}
	o.paths[pid] = pathEntry{path: path, at: time.Now()}
	o.mu.Unlock()
	return path
}
