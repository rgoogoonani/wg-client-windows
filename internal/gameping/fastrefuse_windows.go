package gameping

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// sioTCPInitialRTO is SIO_TCP_INITIAL_RTO (_WSAIOW(IOC_VENDOR, 17)).
const sioTCPInitialRTO = 0x98000011

// tcpInitialRTOParameters mirrors TCP_INITIAL_RTO_PARAMETERS.
type tcpInitialRTOParameters struct {
	Rtt                   uint16
	MaxSynRetransmissions uint8
	_                     uint8
}

// fastRefuse makes a connect fail on the first RST. Without it Windows
// answers a reset by sending the SYN again (twice, 500 ms apart), so a
// closed port takes about a second to refuse and its round trip is lost.
// A lost SYN is not sent again either, which a probe counts as loss.
func fastRefuse(_, _ string, c syscall.RawConn) error {
	return c.Control(func(fd uintptr) {
		params := tcpInitialRTOParameters{
			Rtt:                   0xFFFF, // TCP_INITIAL_RTO_UNSPECIFIED_RTT
			MaxSynRetransmissions: 0xFE,   // TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS
		}
		var n uint32
		// Best effort: an older stack keeps its retries, and Connect then
		// drops the slow refusal.
		_ = windows.WSAIoctl(windows.Handle(fd), sioTCPInitialRTO,
			(*byte)(unsafe.Pointer(&params)), uint32(unsafe.Sizeof(params)),
			nil, 0, &n, nil, 0)
	})
}
