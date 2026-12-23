package udpbind

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// closedPort returns a local UDP port nobody listens on.
func closedPort(t *testing.T) string {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().String()
}

// sendInto sends datagrams from b to a closed port and then one to a socket
// that echoes it. It returns the errors b's receive functions report until
// the echo arrives.
func sendInto(t *testing.T, b conn.Bind) (errs []error, arrived bool) {
	t.Helper()
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	type result struct {
		n   int
		err error
	}
	got := make(chan result, 200)
	for _, fn := range fns {
		go func() {
			bufs, sizes, eps := [][]byte{make([]byte, 1500)}, make([]int, 1), make([]conn.Endpoint, 1)
			if b.BatchSize() > 1 {
				bufs, sizes, eps = make([][]byte, b.BatchSize()), make([]int, b.BatchSize()), make([]conn.Endpoint, b.BatchSize())
				for i := range bufs {
					bufs[i] = make([]byte, 1500)
				}
			}
			for {
				n, err := fn(bufs, sizes, eps)
				got <- result{sizes[0] * min(n, 1), err}
				if errors.Is(err, net.ErrClosed) {
					return
				}
			}
		}()
	}
	ep, err := b.ParseEndpoint(closedPort(t))
	if err != nil {
		t.Fatal(err)
	}
	for range 30 {
		_ = b.Send([][]byte{[]byte("anyone there?")}, ep)
		time.Sleep(2 * time.Millisecond)
	}
	// The other server is there and answers.
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if ep, err = b.ParseEndpoint(srv.LocalAddr().String()); err != nil {
		t.Fatal(err)
	}
	if err := b.Send([][]byte{[]byte("hello")}, ep); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 100)
	_ = srv.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, from, err := srv.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.WriteTo(buf[:n], from); err != nil {
		t.Fatal(err)
	}
	timeout := time.After(3 * time.Second)
	for {
		select {
		case r := <-got:
			if r.err != nil {
				errs = append(errs, r.err)
			} else if r.n == len("hello") {
				return errs, true
			}
		case <-timeout:
			return errs, false
		}
	}
}

// A server that is away must not cost the tunnel its socket.
func TestClosedServerPort(t *testing.T) {
	errs, arrived := sendInto(t, conn.NewDefaultBind())
	t.Logf("the plain socket: %d errors %v, still receives: %v", len(errs), errs[:min(len(errs), 3)], arrived)
	if errs, arrived = sendInto(t, New()); len(errs) > 0 || !arrived {
		t.Fatalf("%d errors, receives: %v: %v", len(errs), arrived, errs)
	}
}
