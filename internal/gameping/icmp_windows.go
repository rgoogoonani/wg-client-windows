//go:build windows

package gameping

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modiphlpapi         = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = modiphlpapi.NewProc("IcmpCreateFile")
	procIcmp6CreateFile = modiphlpapi.NewProc("Icmp6CreateFile")
	procIcmpCloseHandle = modiphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho2Ex = modiphlpapi.NewProc("IcmpSendEcho2Ex")
	procIcmp6SendEcho2  = modiphlpapi.NewProc("Icmp6SendEcho2")
)

// icmpEchoReply32/64 layouts differ only in the Options pointer; we read the
// fields we need by offset from the start, which is the same for both.
type icmpEchoReplyHead struct {
	Address       uint32
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
}

type sockaddrIn6 struct {
	Family   uint16
	Port     uint16
	FlowInfo uint32
	Addr     [16]byte
	ScopeID  uint32
}

const ipSuccess = 0

// osPing uses the ICMP helper API, which needs no privileges. src selects
// the source address (and therefore the interface under the strong host
// model).
func osPing(ctx context.Context, src, ip netip.Addr, timeout time.Duration) (time.Duration, error) {
	if d, ok := ctx.Deadline(); ok {
		if left := time.Until(d); left < timeout {
			timeout = left
		}
	}
	if timeout < 50*time.Millisecond {
		return 0, context.DeadlineExceeded // too little time left to tell
	}
	ip = ip.Unmap()
	data := echoPayload()
	reply := make([]byte, 256+len(data))
	tmo := uint32(timeout / time.Millisecond)
	type result struct {
		rtt time.Duration
		err error
	}
	ch := make(chan result, 1)
	go func() {
		var r result
		r.rtt, r.err = sendEcho(src, ip, data, reply, tmo)
		ch <- r
	}()
	select {
	case r := <-ch:
		return r.rtt, r.err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// preciseRTT refines the whole milliseconds Windows reports with the
// time the call took, when the two agree.
func preciseRTT(ms uint32, el time.Duration) time.Duration {
	rtt := time.Duration(ms) * time.Millisecond
	if el >= rtt && el < rtt+time.Millisecond {
		return el
	}
	return rtt
}

func sendEcho(src, ip netip.Addr, data, reply []byte, tmo uint32) (time.Duration, error) {
	if ip.Is4() {
		h, _, err := procIcmpCreateFile.Call()
		if windows.Handle(h) == windows.InvalidHandle {
			return 0, err
		}
		defer procIcmpCloseHandle.Call(h)
		var srcAddr uint32
		if src.IsValid() && src.Is4() {
			b := src.As4()
			srcAddr = binary.LittleEndian.Uint32(b[:])
		}
		dst := ip.As4()
		watch := startWatch()
		n, _, _ := procIcmpSendEcho2Ex.Call(h, 0, 0, 0,
			uintptr(srcAddr), uintptr(binary.LittleEndian.Uint32(dst[:])),
			uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), 0,
			uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(tmo))
		if n == 0 {
			return 0, errTimeout(ip)
		}
		head := (*icmpEchoReplyHead)(unsafe.Pointer(&reply[0]))
		if head.Status != ipSuccess {
			return 0, errTimeout(ip)
		}
		return preciseRTT(head.RoundTripTime, watch.elapsed()), nil
	}
	h, _, err := procIcmp6CreateFile.Call()
	if windows.Handle(h) == windows.InvalidHandle {
		return 0, err
	}
	defer procIcmpCloseHandle.Call(h)
	var srcSa, dstSa sockaddrIn6
	srcSa.Family = windows.AF_INET6
	dstSa.Family = windows.AF_INET6
	if src.IsValid() && src.Is6() {
		srcSa.Addr = src.As16()
	}
	dstSa.Addr = ip.As16()
	watch := startWatch()
	n, _, _ := procIcmp6SendEcho2.Call(h, 0, 0, 0,
		uintptr(unsafe.Pointer(&srcSa)), uintptr(unsafe.Pointer(&dstSa)),
		uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), 0,
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(tmo))
	if n == 0 {
		return 0, errTimeout(ip)
	}
	// ICMPV6_ECHO_REPLY: IPV6_ADDRESS_EX (26 bytes, packed) then ULONG
	// Status at offset 28 and ULONG RoundTripTime at offset 32.
	status := binary.LittleEndian.Uint32(reply[28:32])
	if status != ipSuccess {
		return 0, errTimeout(ip)
	}
	return preciseRTT(binary.LittleEndian.Uint32(reply[32:36]), watch.elapsed()), nil
}

const refusedRetryDelay = 450 * time.Millisecond

func isOSRefused(err error) bool { return errors.Is(err, windows.WSAECONNREFUSED) }
