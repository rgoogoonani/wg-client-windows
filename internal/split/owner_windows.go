//go:build windows

package split

import (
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

func table(proc *windows.LazyProc, family, class uintptr) []byte {
	size := uint32(64 << 10)
	for i := 0; i < 6; i++ {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, class, 0)
		if r == 0 {
			return buf[:size]
		}
		if r != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			return nil
		}
		size += 64 << 10 // more sockets may open meanwhile
	}
	return nil
}

// pidFor finds the process whose socket is bound to local.
func pidFor(network string, local netip.AddrPort) (uint32, bool) {
	proc, class, v4, v6 := procGetExtendedUdpTable, uintptr(udpTableOwnerPID), udp4Rows, udp6Rows
	if network == "tcp" {
		proc, class, v4, v6 = procGetExtendedTcpTable, tcpTableOwnerPIDAll, tcp4Rows, tcp6Rows
	}
	if pid, ok := ownerIn(table(proc, windows.AF_INET, class), v4, local); ok {
		return pid, true
	}
	return ownerIn(table(proc, windows.AF_INET6, class), v6, local)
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
