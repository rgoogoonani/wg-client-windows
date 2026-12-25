package udpbind

import (
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// openAndClose opens a bind, lets packets in from all sides and closes it
// meanwhile. It returns how long closing took.
func openAndClose() (time.Duration, error) {
	b := newBind()
	fns, port, err := b.Open(0)
	if err != nil {
		return 0, err
	}
	var receivers, sender sync.WaitGroup
	for _, fn := range fns {
		receivers.Go(func() {
			bufs, sizes, eps := [][]byte{make([]byte, 2048)}, make([]int, 1), make([]conn.Endpoint, 1)
			for {
				if _, err := fn(bufs, sizes, eps); errors.Is(err, net.ErrClosed) {
					return
				}
			}
		})
	}
	src, err := net.Dial("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		b.Close()
		return 0, err
	}
	defer src.Close()
	stop := make(chan struct{})
	sender.Go(func() {
		p := make([]byte, 1200)
		for {
			select {
			case <-stop:
				return
			default:
				_, _ = src.Write(p)
			}
		}
	})
	if ep, err := b.ParseEndpoint(src.LocalAddr().String()); err == nil {
		for range 20 {
			_ = b.Send([][]byte{[]byte("hello")}, ep)
		}
	}
	time.Sleep(3 * time.Millisecond)
	start := time.Now()
	err = b.Close()
	took := time.Since(start)
	receivers.Wait()
	close(stop)
	sender.Wait()
	return took, err
}

// Closing a connection while packets arrive once left Windows writing into
// memory that was free already. Now Windows hands back every request first.
func TestCloseWhilePacketsArrive(t *testing.T) {
	if _, ok := newBind().(steady).Bind.(*ringBind); !ok {
		t.Skip("this Windows has no registered I/O")
	}
	before := abandoned.Load()
	var mu sync.Mutex
	var longest time.Duration
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			for range 20 {
				took, err := openAndClose()
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				longest = max(longest, took)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	t.Logf("closing took up to %v", longest)
	if n := abandoned.Load() - before; n > 0 {
		t.Errorf("Windows kept the requests of %d closed sockets", n)
	}
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	heap, _, _ := kernel32.NewProc("GetProcessHeap").Call()
	if ok, _, _ := kernel32.NewProc("HeapValidate").Call(heap, 0, 0); ok == 0 {
		t.Error("the heap of the process is damaged")
	}
}
