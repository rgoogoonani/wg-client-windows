package split

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// udpKey identifies one program socket on one route.
type udpKey struct {
	src   netip.AddrPort
	route Route
	pid   uint32
}

// udpSession is the outside socket of one program socket: every peer the
// program talks to sees the same public port, and peers may write first.
type udpSession struct {
	e   *Engine
	key udpKey
	pc  net.PacketConn
	c   *appCounter

	mu     sync.Mutex
	peers  map[netip.AddrPort]net.Conn // the program's side, per peer
	closed bool
}

// maxUDPPeers bounds the peers of one program socket.
const maxUDPPeers = 4096

var errEngineClosed = errors.New("the split engine is closed")

// udpSession returns the session of a program socket, opening it first if
// needed.
func (e *Engine) udpSession(key udpKey, pd PacketDialer, c *appCounter) (*udpSession, error) {
	e.mu.Lock()
	s := e.udp[key]
	e.mu.Unlock()
	if s != nil {
		return s, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	pc, err := pd.ListenPacket(ctx)
	cancel()
	if err != nil {
		return nil, err
	}
	if c == nil {
		c = &appCounter{} // direct: not counted
	}
	s = &udpSession{e: e, key: key, pc: pc, c: c, peers: map[netip.AddrPort]net.Conn{}}
	e.mu.Lock()
	if cur := e.udp[key]; cur != nil { // another packet was faster
		e.mu.Unlock()
		pc.Close()
		return cur, nil
	}
	if e.open == nil {
		e.mu.Unlock()
		pc.Close()
		return nil, errEngineClosed
	}
	e.udp[key] = s
	e.open[pc] = struct{}{}
	e.mu.Unlock()
	e.flows.Add(1)
	go s.receive()
	return s, nil
}

// serve carries a flow the program started.
func (s *udpSession) serve(in net.Conn, peer netip.AddrPort) {
	if !s.join(in, peer) {
		in.Close()
		return
	}
	s.run(in, peer)
}

// run carries the program's packets to one peer until the flow is idle.
func (s *udpSession) run(in net.Conn, peer netip.AddrPort) {
	defer in.Close()
	defer s.leave(in, peer)
	to := net.UDPAddrFromAddrPort(peer)
	buf := make([]byte, 65535)
	fails := 0
	for {
		// Received packets push this deadline back too (see receive).
		_ = in.SetReadDeadline(time.Now().Add(udpIdle))
		n, err := in.Read(buf)
		if err != nil {
			return
		}
		if _, err := s.pc.WriteTo(buf[:n], to); err != nil {
			// One packet may be refused (too long, no route for a moment);
			// a dead socket fails every time.
			if fails++; fails > 4 || errors.Is(err, net.ErrClosed) {
				s.close()
				return
			}
			continue
		}
		fails = 0
		s.c.tx.Add(uint64(n))
	}
}

func (s *udpSession) join(in net.Conn, peer netip.AddrPort) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || len(s.peers) >= maxUDPPeers {
		return false
	}
	s.peers[peer] = in
	return true
}

func (s *udpSession) leave(in net.Conn, peer netip.AddrPort) {
	s.mu.Lock()
	if s.peers[peer] == in {
		delete(s.peers, peer)
	}
	last := len(s.peers) == 0
	s.mu.Unlock()
	if last {
		s.close()
	}
}

// receive hands packets from outside to the program.
func (s *udpSession) receive() {
	defer s.close()
	buf := make([]byte, 65535)
	for {
		n, from, err := s.pc.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		peer := netip.AddrPortFrom(ua.AddrPort().Addr().Unmap(), uint16(ua.Port))
		in := s.peer(peer)
		if in == nil {
			continue
		}
		s.c.rx.Add(uint64(n))
		_ = in.SetReadDeadline(time.Now().Add(udpIdle))
		_, _ = in.Write(buf[:n])
	}
}

// peer returns the program's side for a peer; one that writes first gets
// its own flow.
func (s *udpSession) peer(peer netip.AddrPort) net.Conn {
	s.mu.Lock()
	in := s.peers[peer]
	full := s.closed || len(s.peers) >= maxUDPPeers
	s.mu.Unlock()
	if in != nil || full || !peer.Addr().Is4() {
		return in
	}
	conn, err := gonet.DialUDP(s.e.stack, fullAddr(peer), fullAddr(s.key.src), ipv4.ProtocolNumber)
	if err != nil {
		// The program writes to this peer at the same moment.
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.peers[peer]
	}
	if !s.join(conn, peer) {
		conn.Close()
		return nil
	}
	go s.run(conn, peer)
	return conn
}

func (s *udpSession) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	peers := s.peers
	s.peers = nil
	s.mu.Unlock()
	s.e.mu.Lock()
	if s.e.udp[s.key] == s {
		delete(s.e.udp, s.key)
	}
	delete(s.e.open, s.pc)
	s.e.mu.Unlock()
	s.e.flows.Add(-1)
	s.pc.Close()
	for _, in := range peers {
		in.Close()
	}
}

func fullAddr(a netip.AddrPort) *tcpip.FullAddress {
	return &tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFromSlice(a.Addr().AsSlice()), Port: a.Port()}
}
