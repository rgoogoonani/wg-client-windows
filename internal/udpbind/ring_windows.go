/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package udpbind

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn/winrio"
	"golang.org/x/sys/windows"
)

// The registered I/O sockets of WireGuard (conn/bind_windows.go of
// amneziawg-go) with another way to close them.
//
// Windows writes finished requests into queues that the process shares with
// it, and closing a queue frees its memory. The original closes the queues
// first and the socket last, so a packet that arrives in between is written
// into memory that is free, or belongs to someone else by then. A test that
// opens and closes twelve connections damaged the heap in 38 of 2342 runs,
// and Windows ends a process with a damaged heap on the spot (0xc0000374):
// the service, and with it the tunnel. Here the socket goes first, and the
// queues follow when Windows has handed back every request.

const (
	packetsPerRing = 1024
	bytesPerPacket = 2048 - 32
	receiveSpins   = 15
	// drainTime is how long Windows gets to hand back the requests of
	// closed sockets.
	drainTime = 2 * time.Second
)

type ringPacket struct {
	addr conn.WinRingEndpoint
	data [bytesPerPacket]byte
}

type ringBuffer struct {
	packets    *[packetsPerRing]ringPacket // from Windows, not Go's memory
	head, tail uint32
	id         winrio.BufferId
	iocp       windows.Handle
	isFull     bool
	cq         winrio.Cq
	mu         sync.Mutex
	overlapped windows.Overlapped
}

// push takes the next free packet of the ring and returns its number.
func (rb *ringBuffer) push() uint32 {
	if rb.isFull {
		panic("ring is full")
	}
	i := rb.tail % packetsPerRing
	rb.tail++
	rb.isFull = rb.tail%packetsPerRing == rb.head%packetsPerRing
	return i
}

// unpush takes back the last push: Windows did not accept the request.
func (rb *ringBuffer) unpush() {
	rb.tail--
	rb.isFull = false
}

func (rb *ringBuffer) release(count uint32) {
	if count == 0 {
		return
	}
	rb.head += count
	rb.isFull = false
}

// buffers tells Windows where the data and the address of a packet are.
func (rb *ringBuffer) buffers(i uint32, length int) (data, addr *winrio.Buffer) {
	var p ringPacket
	start := uintptr(i) * unsafe.Sizeof(p)
	data = &winrio.Buffer{
		Id:     rb.id,
		Offset: uint32(start + unsafe.Offsetof(p.data)),
		Length: uint32(length),
	}
	addr = &winrio.Buffer{
		Id:     rb.id,
		Offset: uint32(start + unsafe.Offsetof(p.addr)),
		Length: uint32(unsafe.Sizeof(p.addr)),
	}
	return data, addr
}

func (rb *ringBuffer) open() error {
	const size = unsafe.Sizeof([packetsPerRing]ringPacket{})
	mem, err := windows.VirtualAlloc(0, size, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return err
	}
	rb.packets = *(**[packetsPerRing]ringPacket)(unsafe.Pointer(&mem))
	rb.id, err = winrio.RegisterPointer(unsafe.Pointer(rb.packets), uint32(size))
	if err != nil {
		return err
	}
	rb.iocp, err = windows.CreateIoCompletionPort(windows.InvalidHandle, 0, 0, 0)
	if err != nil {
		return err
	}
	rb.cq, err = winrio.CreateIOCPCompletionQueue(packetsPerRing, rb.iocp, 0, &rb.overlapped)
	return err
}

// drain collects the requests Windows still held when the socket was closed.
// Nothing writes to the ring and its queue after that.
func (rb *ringBuffer) drain(deadline time.Time) bool {
	if rb.cq == 0 {
		return true
	}
	var results [packetsPerRing]winrio.Result
	for rb.head != rb.tail {
		if n := winrio.DequeueCompletion(rb.cq, results[:]); n > 0 {
			rb.release(n)
			continue
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
	return true
}

// abandoned counts rings whose memory was kept because Windows did not hand
// back all requests in time.
var abandoned atomic.Int32

// close frees the ring. The socket must be closed already.
func (rb *ringBuffer) close(deadline time.Time) {
	if rb.drain(deadline) {
		if rb.cq != 0 {
			winrio.CloseCompletionQueue(rb.cq)
		}
		if rb.id != 0 {
			winrio.DeregisterBuffer(rb.id)
		}
		if rb.packets != nil {
			windows.VirtualFree(uintptr(unsafe.Pointer(rb.packets)), 0, windows.MEM_RELEASE)
		}
	} else {
		abandoned.Add(1) // losing this memory beats freeing it too early
	}
	if rb.iocp != 0 {
		windows.CloseHandle(rb.iocp)
	}
	rb.packets, rb.id, rb.iocp, rb.cq = nil, 0, 0, 0
	rb.head, rb.tail, rb.isFull = 0, 0, false
}

// ringSocket is the socket of one address family.
type ringSocket struct {
	sock      windows.Handle
	rx, tx    ringBuffer
	rq        winrio.Rq
	mu        sync.Mutex
	blackhole bool
}

func (s *ringSocket) open(family int32, sa windows.Sockaddr) (windows.Sockaddr, error) {
	var err error
	s.sock, err = winrio.Socket(family, windows.SOCK_DGRAM, windows.IPPROTO_UDP)
	if err != nil {
		s.sock = 0
		return nil, err
	}
	if err = s.rx.open(); err != nil {
		return nil, err
	}
	if err = s.tx.open(); err != nil {
		return nil, err
	}
	s.rq, err = winrio.CreateRequestQueue(s.sock, packetsPerRing, 1, packetsPerRing, 1, s.rx.cq, s.tx.cq, 0)
	if err != nil {
		return nil, err
	}
	if err = windows.Bind(s.sock, sa); err != nil {
		return nil, err
	}
	return windows.Getsockname(s.sock)
}

func (s *ringSocket) insertReceiveRequest() error {
	i := s.rx.push()
	data, addr := s.rx.buffers(i, bytesPerPacket)
	s.mu.Lock()
	defer s.mu.Unlock()
	err := winrio.ReceiveEx(s.rq, data, 1, nil, addr, nil, nil, 0, uintptr(i))
	if err != nil {
		s.rx.unpush()
	}
	return err
}

//go:linkname procyield runtime.procyield
func procyield(cycles uint32)

func (s *ringSocket) receive(buf []byte, isOpen *atomic.Uint32) (int, conn.Endpoint, error) {
	if isOpen.Load() != 1 {
		return 0, nil, net.ErrClosed
	}
	s.rx.mu.Lock()
	defer s.rx.mu.Unlock()

	var err error
	var count uint32
	var results [1]winrio.Result
retry:
	count = 0
	for tries := 0; count == 0 && tries < receiveSpins; tries++ {
		if tries > 0 {
			if isOpen.Load() != 1 {
				return 0, nil, net.ErrClosed
			}
			procyield(1)
		}
		count = winrio.DequeueCompletion(s.rx.cq, results[:])
	}
	if count == 0 {
		err = winrio.Notify(s.rx.cq)
		if err != nil {
			return 0, nil, err
		}
		var bytes uint32
		var key uintptr
		var overlapped *windows.Overlapped
		err = windows.GetQueuedCompletionStatus(s.rx.iocp, &bytes, &key, &overlapped, windows.INFINITE)
		if err != nil {
			return 0, nil, err
		}
		if isOpen.Load() != 1 {
			return 0, nil, net.ErrClosed
		}
		count = winrio.DequeueCompletion(s.rx.cq, results[:])
		if count == 0 {
			return 0, nil, io.ErrNoProgress
		}
	}
	s.rx.release(1)
	err = s.insertReceiveRequest()
	if err != nil {
		return 0, nil, err
	}
	// We limit the MTU well below the 65k max for practicality, but this means a remote host can still send us
	// huge packets. Just try again when this happens. The infinite loop this could cause is still limited to
	// attacker bandwidth, just like the rest of the receive path.
	if windows.Errno(results[0].Status) == windows.WSAEMSGSIZE {
		if isOpen.Load() != 1 {
			return 0, nil, net.ErrClosed
		}
		goto retry
	}
	if results[0].Status != 0 {
		return 0, nil, windows.Errno(results[0].Status)
	}
	packet := &s.rx.packets[results[0].RequestContext]
	ep := packet.addr
	n := copy(buf, packet.data[:results[0].BytesTransferred])
	return n, &ep, nil
}

func (s *ringSocket) send(buf []byte, ep *conn.WinRingEndpoint, isOpen *atomic.Uint32) error {
	if isOpen.Load() != 1 {
		return net.ErrClosed
	}
	if len(buf) > bytesPerPacket {
		return io.ErrShortBuffer
	}
	s.tx.mu.Lock()
	defer s.tx.mu.Unlock()
	var results [packetsPerRing]winrio.Result
	count := winrio.DequeueCompletion(s.tx.cq, results[:])
	if count == 0 && s.tx.isFull {
		err := winrio.Notify(s.tx.cq)
		if err != nil {
			return err
		}
		var bytes uint32
		var key uintptr
		var overlapped *windows.Overlapped
		err = windows.GetQueuedCompletionStatus(s.tx.iocp, &bytes, &key, &overlapped, windows.INFINITE)
		if err != nil {
			return err
		}
		if isOpen.Load() != 1 {
			return net.ErrClosed
		}
		count = winrio.DequeueCompletion(s.tx.cq, results[:])
		if count == 0 {
			return io.ErrNoProgress
		}
	}
	s.tx.release(count)
	i := s.tx.push()
	s.tx.packets[i].addr = *ep
	data, addr := s.tx.buffers(i, copy(s.tx.packets[i].data[:], buf))
	s.mu.Lock()
	defer s.mu.Unlock()
	err := winrio.SendEx(s.rq, data, 1, nil, addr, nil, nil, 0, 0)
	if err != nil {
		s.tx.unpush()
	}
	return err
}

// ringBind uses Windows registered I/O for fast ring buffered networking.
type ringBind struct {
	v4, v6 ringSocket
	mu     sync.RWMutex
	isOpen atomic.Uint32 // 0, 1, or 2
}

var (
	_ conn.Bind                  = (*ringBind)(nil)
	_ conn.BindSocketToInterface = (*ringBind)(nil)
)

func (*ringBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return (*conn.WinRingBind)(nil).ParseEndpoint(s)
}

// closeSockets ends the sockets first, so that Windows gives up its requests,
// and then frees the rings. See the top of this file.
func (bind *ringBind) closeSockets() {
	bind.isOpen.Store(0)
	sockets := []*ringSocket{&bind.v4, &bind.v6}
	for _, s := range sockets {
		if s.sock != 0 {
			windows.Closesocket(s.sock)
		}
	}
	deadline := time.Now().Add(drainTime)
	for _, s := range sockets {
		s.rx.close(deadline)
		s.tx.close(deadline)
		s.sock, s.rq, s.blackhole = 0, 0, false
	}
}

func (bind *ringBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	bind.mu.Lock()
	defer bind.mu.Unlock()
	if bind.isOpen.Load() != 0 {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	for tries := 0; ; tries++ {
		selected, err := bind.openSockets(port)
		if err == nil {
			bind.isOpen.Store(1)
			return []conn.ReceiveFunc{bind.receiveIPv4, bind.receiveIPv6}, selected, nil
		}
		bind.closeSockets()
		// Windows picks a port that is free for IPv4. Someone may have it
		// for IPv6: take another one.
		if port != 0 || !errors.Is(err, windows.WSAEADDRINUSE) || tries == 20 {
			return nil, 0, err
		}
	}
}

func (bind *ringBind) openSockets(port uint16) (uint16, error) {
	sa, err := bind.v4.open(windows.AF_INET, &windows.SockaddrInet4{Port: int(port)})
	if err != nil {
		return 0, err
	}
	sa, err = bind.v6.open(windows.AF_INET6, &windows.SockaddrInet6{Port: sa.(*windows.SockaddrInet4).Port})
	if err != nil {
		return 0, err
	}
	for range packetsPerRing {
		if err := bind.v4.insertReceiveRequest(); err != nil {
			return 0, err
		}
		if err := bind.v6.insertReceiveRequest(); err != nil {
			return 0, err
		}
	}
	return uint16(sa.(*windows.SockaddrInet6).Port), nil
}

func (bind *ringBind) Close() error {
	bind.mu.RLock()
	if bind.isOpen.Load() != 1 {
		bind.mu.RUnlock()
		return nil
	}
	bind.isOpen.Store(2)
	windows.PostQueuedCompletionStatus(bind.v4.rx.iocp, 0, 0, nil)
	windows.PostQueuedCompletionStatus(bind.v4.tx.iocp, 0, 0, nil)
	windows.PostQueuedCompletionStatus(bind.v6.rx.iocp, 0, 0, nil)
	windows.PostQueuedCompletionStatus(bind.v6.tx.iocp, 0, 0, nil)
	bind.mu.RUnlock()
	bind.mu.Lock()
	defer bind.mu.Unlock()
	bind.closeSockets()
	return nil
}

func (bind *ringBind) BatchSize() int { return 1 }

func (bind *ringBind) SetMark(mark uint32) error { return nil }

func (bind *ringBind) receiveIPv4(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	bind.mu.RLock()
	defer bind.mu.RUnlock()
	n, ep, err := bind.v4.receive(bufs[0], &bind.isOpen)
	sizes[0] = n
	eps[0] = ep
	return 1, err
}

func (bind *ringBind) receiveIPv6(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	bind.mu.RLock()
	defer bind.mu.RUnlock()
	n, ep, err := bind.v6.receive(bufs[0], &bind.isOpen)
	sizes[0] = n
	eps[0] = ep
	return 1, err
}

func (bind *ringBind) Send(bufs [][]byte, endpoint conn.Endpoint) error {
	ep, ok := endpoint.(*conn.WinRingEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	bind.mu.RLock()
	defer bind.mu.RUnlock()
	s := &bind.v6
	if ep.DstIP().Is4() {
		s = &bind.v4
	}
	if s.blackhole {
		return nil
	}
	for _, buf := range bufs {
		if err := s.send(buf, ep, &bind.isOpen); err != nil {
			return err
		}
	}
	return nil
}

func (bind *ringBind) BindSocketToInterface4(interfaceIndex uint32, blackhole bool) error {
	const IP_UNICAST_IF = 31
	bind.mu.RLock()
	defer bind.mu.RUnlock()
	if bind.isOpen.Load() != 1 {
		return net.ErrClosed
	}
	// MSDN says for IPv4 this needs to be in net byte order, so that it's like an IP address with leading zeros.
	var bytes [4]byte
	binary.BigEndian.PutUint32(bytes[:], interfaceIndex)
	err := windows.SetsockoptInt(bind.v4.sock, windows.IPPROTO_IP, IP_UNICAST_IF, int(binary.NativeEndian.Uint32(bytes[:])))
	if err != nil {
		return err
	}
	bind.v4.blackhole = blackhole
	return nil
}

func (bind *ringBind) BindSocketToInterface6(interfaceIndex uint32, blackhole bool) error {
	const IPV6_UNICAST_IF = 31
	bind.mu.RLock()
	defer bind.mu.RUnlock()
	if bind.isOpen.Load() != 1 {
		return net.ErrClosed
	}
	err := windows.SetsockoptInt(bind.v6.sock, windows.IPPROTO_IPV6, IPV6_UNICAST_IF, int(interfaceIndex))
	if err != nil {
		return err
	}
	bind.v6.blackhole = blackhole
	return nil
}
