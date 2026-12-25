//go:build linux

package ovpnserver

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

// Body is served by the HTTP server inside the VPN.
const Body = "hello from the openvpn test server"

// Server is an OpenVPN server running in its own network namespace,
// reachable from the host over a veth pair.
type Server struct {
	PKI *PKI
	// Host is the server's address as seen from the host.
	Host  string
	Port  int
	Proto string
	// Gateway is the server's address inside the VPN; HTTP is served on
	// Gateway:8080.
	Gateway string
	// User and Password are accepted when the server checks logins.
	User, Password string
	ns             string
}

// Options for Start.
type Options struct {
	Proto string
	// Auth makes the server require User / Password.
	Auth bool
	// Push lists options pushed to clients. {gateway} in them stands for
	// Server.Gateway.
	Push []string
	// Extra are more config lines for the server.
	Extra []string
}

func run(t testing.TB, args ...string) {
	t.Helper()
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v %s", strings.Join(args, " "), err, out)
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// claimNetwork picks the third number of the server's addresses. Tests run
// side by side, in several processes too, and two servers with one address
// take each other's clients. An abstract socket marks a number as taken for
// as long as the test runs.
func claimNetwork(t testing.TB) int {
	t.Helper()
	for range 1000 {
		n, _ := rand.Int(rand.Reader, big.NewInt(240))
		octet := int(n.Int64()) + 10
		if l, err := net.Listen("unix", fmt.Sprintf("@wgc-ovpnserver-%d", octet)); err == nil {
			t.Cleanup(func() { l.Close() })
			return octet
		}
	}
	t.Fatal("no free test network")
	return 0
}

// Start runs a server; the test is skipped when the machine cannot (not
// root, no openvpn or iproute2).
func Start(t testing.TB, o Options) *Server {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	exe, err := exec.LookPath("openvpn")
	if err != nil {
		t.Skip("needs openvpn")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs iproute2")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("needs /dev/net/tun")
	}
	pki, err := NewPKI()
	if err != nil {
		t.Fatal(err)
	}
	octet := claimNetwork(t)
	id := randHex(3)
	s := &Server{
		PKI:      pki,
		Host:     fmt.Sprintf("10.201.%d.2", octet),
		Port:     1194,
		Proto:    o.Proto,
		Gateway:  fmt.Sprintf("10.98.%d.1", octet),
		User:     "alice",
		Password: `s3 "cr\et`,
		ns:       "wgcovpn" + id,
	}
	hostIf, nsIf := "wgch"+id, "wgcn"+id
	run(t, "ip", "netns", "add", s.ns)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", s.ns).Run() })
	run(t, "ip", "link", "add", hostIf, "type", "veth", "peer", "name", nsIf)
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", hostIf).Run() })
	run(t, "ip", "link", "set", nsIf, "netns", s.ns)
	run(t, "ip", "addr", "add", fmt.Sprintf("10.201.%d.1/24", octet), "dev", hostIf)
	run(t, "ip", "link", "set", hostIf, "up")
	run(t, "ip", "-n", s.ns, "addr", "add", s.Host+"/24", "dev", nsIf)
	run(t, "ip", "-n", s.ns, "link", "set", nsIf, "up")
	run(t, "ip", "-n", s.ns, "link", "set", "lo", "up")

	s.serveHTTP(t)
	s.serveDNS(t)

	dir := t.TempDir()
	so := ServerOptions{Port: s.Port, Proto: o.Proto, Subnet: fmt.Sprintf("10.98.%d.0 255.255.255.0", octet), Extra: o.Extra}
	for _, p := range o.Push {
		so.Push = append(so.Push, strings.ReplaceAll(p, "{gateway}", s.Gateway))
	}
	if o.Auth {
		expected := filepath.Join(dir, "expected")
		if err := os.WriteFile(expected, []byte(s.User+"\n"+s.Password+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		script := filepath.Join(dir, "auth.sh")
		body := fmt.Sprintf("#!/bin/sh\n[ \"$(sed -n 1p \"$1\")\" = \"$(sed -n 1p %[1]s)\" ] && [ \"$(sed -n 2p \"$1\")\" = \"$(sed -n 2p %[1]s)\" ]\n", expected)
		if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		so.AuthScript = script
	}
	cfg := filepath.Join(dir, "server.conf")
	if err := os.WriteFile(cfg, []byte(pki.ServerConfig(so)), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", s.ns, exe, "--config", cfg)
	cmd.Dir = dir
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	logDone := make(chan struct{})
	go func() {
		defer close(logDone)
		sc := bufio.NewScanner(out)
		once := false
		for sc.Scan() {
			line := sc.Text()
			t.Logf("server: %s", line)
			if !once && strings.Contains(line, "Initialization Sequence Completed") {
				once = true
				close(ready)
			}
		}
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(unix.SIGTERM)
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		<-logDone
	})
	select {
	case <-ready:
	case <-time.After(20 * time.Second):
		t.Fatal("openvpn server did not start")
	}
	return s
}

// serveHTTP listens on port 8080 inside the namespace: the socket is
// created from a thread that temporarily joins the namespace.
func (s *Server) serveHTTP(t testing.TB) {
	t.Helper()
	ln, err := inNS(s.ns, func() (net.Listener, error) { return net.Listen("tcp4", "0.0.0.0:8080") })
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			w.Write(make([]byte, 256<<10))
			return
		}
		io.WriteString(w, Body)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
}

// InsideName is known only to the DNS server on Gateway:53 inside the VPN;
// it is the gateway's address.
const InsideName = "inside.test"

func (s *Server) serveDNS(t testing.TB) {
	t.Helper()
	c, err := inNS(s.ns, func() (net.PacketConn, error) { return net.ListenPacket("udp4", "0.0.0.0:53") })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) == 0 {
				continue
			}
			q.Response, q.RecursionAvailable, q.Additionals = true, true, nil
			if name := q.Questions[0].Name; name.String() != InsideName+"." {
				q.RCode = dnsmessage.RCodeNameError
			} else if q.Questions[0].Type == dnsmessage.TypeA {
				q.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 1},
					Body:   &dnsmessage.AResource{A: netip.MustParseAddr(s.Gateway).As4()},
				}}
			}
			if b, err := q.Pack(); err == nil {
				_, _ = c.WriteTo(b, from)
			}
		}
	}()
}

// inNS opens a socket inside the namespace.
func inNS[T any](ns string, open func() (T, error)) (T, error) {
	type result struct {
		sock T
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		// The thread is left locked (and so discarded by the runtime when
		// this goroutine ends) if switching back fails.
		runtime.LockOSThread()
		orig, err := os.Open("/proc/thread-self/ns/net")
		if err != nil {
			ch <- result{err: err}
			return
		}
		defer orig.Close()
		target, err := os.Open("/run/netns/" + ns)
		if err != nil {
			ch <- result{err: err}
			return
		}
		defer target.Close()
		if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
			ch <- result{err: err}
			return
		}
		sock, err := open()
		if unix.Setns(int(orig.Fd()), unix.CLONE_NEWNET) == nil {
			runtime.UnlockOSThread()
		}
		ch <- result{sock, err}
	}()
	r := <-ch
	return r.sock, r.err
}

// ClientConfig is a client profile for this server.
func (s *Server) ClientConfig(withAuth bool) string {
	return s.PKI.ClientConfig(s.Host, s.Port, s.Proto, withAuth)
}
