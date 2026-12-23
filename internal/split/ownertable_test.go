package split

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func makeTable(l tableLayout, rows ...struct {
	addr string
	port uint16
	pid  uint32
}) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(len(rows)))
	for _, r := range rows {
		row := make([]byte, l.row)
		copy(row[l.addr:], netip.MustParseAddr(r.addr).AsSlice())
		binary.BigEndian.PutUint16(row[l.port:], r.port)
		binary.LittleEndian.PutUint32(row[l.pid:], r.pid)
		b = append(b, row...)
	}
	return b
}

func TestOwnerIn(t *testing.T) {
	type sock = struct {
		addr string
		port uint16
		pid  uint32
	}
	local := netip.MustParseAddrPort("198.18.0.1:5000")
	for _, c := range []struct {
		name   string
		layout tableLayout
		socks  []sock
		pid    uint32
		ok     bool
	}{
		{"exact beats any", udp4Rows, []sock{{"0.0.0.0", 5000, 7}, {"198.18.0.1", 5000, 8}}, 8, true},
		{"any address", udp4Rows, []sock{{"10.0.0.1", 5000, 1}, {"0.0.0.0", 5001, 2}, {"0.0.0.0", 5000, 7}}, 7, true},
		{"tcp", tcp4Rows, []sock{{"198.18.0.1", 5000, 9}}, 9, true},
		{"dual stack udp", udp6Rows, []sock{{"::1", 5000, 1}, {"::", 5000, 11}}, 11, true},
		{"mapped tcp", tcp6Rows, []sock{{"::", 5000, 1}, {"::ffff:198.18.0.1", 5000, 12}}, 12, true},
		{"nobody", udp6Rows, []sock{{"fe80::1", 5000, 1}}, 0, false},
		{"empty", tcp4Rows, nil, 0, false},
	} {
		pid, ok := ownerIn(makeTable(c.layout, c.socks...), c.layout, local)
		if pid != c.pid || ok != c.ok {
			t.Errorf("%s: %d %v", c.name, pid, ok)
		}
	}
	if _, ok := ownerIn([]byte{5, 0, 0, 0, 1}, tcp4Rows, local); ok {
		t.Error("cut off table")
	}
}
