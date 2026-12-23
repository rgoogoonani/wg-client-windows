package split

import (
	"context"
	"encoding/binary"
	"net/netip"
	"time"
)

// The user space stack accepts every address, so it would answer every
// ping itself, in no time and for servers that do not even exist. Echo
// requests are therefore carried out for real, over the route their
// destination takes.

const pingTimeout = 5 * time.Second

func ipv4HeaderLen(pkt []byte) int { return int(pkt[0]&0x0f) * 4 }

// isEchoRequest reports whether pkt is a whole IPv4 echo request.
func isEchoRequest(pkt []byte) bool {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 1 {
		return false
	}
	n := ipv4HeaderLen(pkt)
	fragment := binary.BigEndian.Uint16(pkt[6:])&0x3fff != 0 // MF or an offset
	return n >= 20 && len(pkt) >= n+8 && pkt[n] == 8 && !fragment
}

// toUs reports whether pkt is for the capture adapter's own network.
func (e *Engine) toUs(pkt []byte) bool {
	return netip.AddrFrom4([4]byte(pkt[16:20])) == e.opts.DNSAddr
}

func (e *Engine) handlePing(pkt []byte) {
	select {
	case e.pings <- struct{}{}:
	default:
		return // a flood: drop, like a busy network
	}
	pkt = append([]byte(nil), pkt...)
	go func() {
		defer func() { <-e.pings }()
		dst := netip.AddrFrom4([4]byte(pkt[16:20]))
		// Windows does not tell which program pings, so only the
		// destination and the mode decide.
		pinger := e.opts.PingVPN
		if e.rules.Load().Decide(App{}, false, dst, &e.learned) == RouteDirect {
			pinger = e.opts.PingDirect
		}
		if pinger == nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), pingTimeout)
		defer cancel()
		if _, err := pinger.Ping(ctx, dst, pingTimeout); err != nil || e.closed.Load() {
			return
		}
		out := make([]byte, devOffset, devOffset+len(pkt))
		out = append(out, echoReply(pkt)...)
		_, _ = e.opts.Device.Write([][]byte{out}, devOffset)
	}()
}

// echoReply turns an echo request into its reply, in place.
func echoReply(pkt []byte) []byte {
	n := ipv4HeaderLen(pkt)
	pkt = pkt[:min(len(pkt), max(n+8, int(binary.BigEndian.Uint16(pkt[2:]))))]
	var src [4]byte
	copy(src[:], pkt[12:16])
	copy(pkt[12:16], pkt[16:20])
	copy(pkt[16:20], src[:])
	pkt[8] = 64 // TTL
	binary.BigEndian.PutUint16(pkt[10:], 0)
	binary.BigEndian.PutUint16(pkt[10:], checksum(pkt[:n]))
	pkt[n] = 0 // echo reply
	binary.BigEndian.PutUint16(pkt[n+2:], 0)
	binary.BigEndian.PutUint16(pkt[n+2:], checksum(pkt[n:]))
	return pkt
}

func checksum(b []byte) uint16 {
	var sum uint32
	for ; len(b) >= 2; b = b[2:] {
		sum += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
