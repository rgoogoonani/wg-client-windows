// Command riostress (temporary) opens and closes WireGuard's Windows sockets
// while packets arrive, to look for the heap corruption seen in CI. Without
// arguments it runs itself again and again and counts how the runs end.
package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "child" {
		child(os.Args[2], 10*time.Second)
		return
	}
	mode := os.Args[1]
	minutes, _ := strconv.Atoi(os.Args[2])
	end := time.Now().Add(time.Duration(minutes) * time.Minute)
	var runs, bad atomic.Int32
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(end) {
				out, err := exec.Command(os.Args[0], "child", mode).CombinedOutput()
				n := runs.Add(1)
				if ee, ok := err.(*exec.ExitError); ok {
					bad.Add(1)
					if len(out) > 1500 {
						out = out[:1500]
					}
					fmt.Printf("run %d: exit 0x%08x %s\n", n, uint32(ee.ExitCode()), out)
				}
			}
		}()
	}
	wg.Wait()
	fmt.Printf("mode %s: runs %d, ended badly %d\n", mode, runs.Load(), bad.Load())
}

func child(mode string, d time.Duration) {
	end := time.Now().Add(d)
	var wg sync.WaitGroup
	var opened atomic.Int64
	// Things of other code on the same heap: sockets and lookups.
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(end) {
				if c, err := net.ListenPacket("udp4", "127.0.0.1:0"); err == nil {
					c.Close()
				}
				if l, err := net.Listen("tcp4", "127.0.0.1:0"); err == nil {
					if c, err := net.Dial("tcp4", l.Addr().String()); err == nil {
						c.Close()
					}
					l.Close()
				}
				_, _ = net.LookupHost("localhost")
			}
		}()
	}
	if mode != "none" {
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for time.Now().Before(end) {
					cycle()
					opened.Add(1)
				}
			}()
		}
	}
	wg.Wait()
	fmt.Println("binds opened:", opened.Load())
}

// cycle opens a bind, lets packets in and closes it meanwhile.
func cycle() {
	b := conn.NewDefaultBind()
	fns, port, err := b.Open(0)
	if err != nil {
		fmt.Println("open:", err)
		time.Sleep(50 * time.Millisecond)
		return
	}
	var wg sync.WaitGroup
	for _, fn := range fns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			bufs, sizes, eps := make([][]byte, b.BatchSize()), make([]int, b.BatchSize()), make([]conn.Endpoint, b.BatchSize())
			for i := range bufs {
				bufs[i] = make([]byte, 2048)
			}
			for {
				if _, err := fn(bufs, sizes, eps); err != nil {
					return
				}
			}
		}()
	}
	src, err := net.Dial("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		panic(err)
	}
	stop := make(chan struct{})
	var sender sync.WaitGroup
	sender.Add(1)
	go func() {
		defer sender.Done()
		p := make([]byte, 1200)
		for {
			select {
			case <-stop:
				return
			default:
				_, _ = src.Write(p)
			}
		}
	}()
	ep, err := b.ParseEndpoint(src.LocalAddr().String())
	if err == nil {
		for range 20 {
			_ = b.Send([][]byte{[]byte("hello")}, ep)
		}
	}
	time.Sleep(5 * time.Millisecond)
	b.Close()
	time.Sleep(2 * time.Millisecond)
	close(stop)
	sender.Wait()
	src.Close()
	wg.Wait()
}
