package split

import (
	"encoding/binary"
	"net/netip"
)

// tableLayout describes the rows of one of Windows' socket tables.
type tableLayout struct {
	row, addr, addrLen, port, pid int
}

// The *_OWNER_PID rows of GetExtendedTcpTable and GetExtendedUdpTable.
// IPv6 sockets carry IPv4 traffic, too (many games open them that way).
var (
	tcp4Rows = tableLayout{row: 24, addr: 4, addrLen: 4, port: 8, pid: 20}
	udp4Rows = tableLayout{row: 12, addr: 0, addrLen: 4, port: 4, pid: 8}
	tcp6Rows = tableLayout{row: 56, addr: 0, addrLen: 16, port: 20, pid: 52}
	udp6Rows = tableLayout{row: 28, addr: 0, addrLen: 16, port: 20, pid: 24}
)

// ownerIn finds the process whose socket is bound to local, or else to its
// port on every address.
func ownerIn(table []byte, l tableLayout, local netip.AddrPort) (pid uint32, ok bool) {
	if len(table) < 4 {
		return 0, false
	}
	n := int(binary.LittleEndian.Uint32(table))
	table = table[4:]
	for ; n > 0 && len(table) >= l.row; n, table = n-1, table[l.row:] {
		row := table[:l.row]
		if binary.BigEndian.Uint16(row[l.port:]) != local.Port() {
			continue
		}
		a, _ := netip.AddrFromSlice(row[l.addr : l.addr+l.addrLen])
		a = a.Unmap()
		if a == local.Addr() {
			return binary.LittleEndian.Uint32(row[l.pid:]), true
		}
		if a.IsUnspecified() && !ok {
			pid, ok = binary.LittleEndian.Uint32(row[l.pid:]), true
		}
	}
	return pid, ok
}
