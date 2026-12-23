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
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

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
	// Push lists options pushed to clients.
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
	n, _ := rand.Int(rand.Reader, big.NewInt(240))
	octet := int(n.Int64()) + 10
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

	dir := t.TempDir()
	so := ServerOptions{Port: s.Port, Proto: o.Proto, Subnet: fmt.Sprintf("10.98.%d.0 255.255.255.0", octet), Push: o.Push, Extra: o.Extra}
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
	ln, err := listenInNS(s.ns, "tcp4", "0.0.0.0:8080")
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

func listenInNS(ns, network, addr string) (net.Listener, error) {
	type result struct {
		ln  net.Listener
		err error
	}
	ch := make(chan result, 1)
	go func() {
		// The thread is left locked (and so discarded by the runtime when
		// this goroutine ends) if switching back fails.
		runtime.LockOSThread()
		orig, err := os.Open("/proc/thread-self/ns/net")
		if err != nil {
			ch <- result{nil, err}
			return
		}
		defer orig.Close()
		target, err := os.Open("/run/netns/" + ns)
		if err != nil {
			ch <- result{nil, err}
			return
		}
		defer target.Close()
		if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
			ch <- result{nil, err}
			return
		}
		ln, err := net.Listen(network, addr)
		if unix.Setns(int(orig.Fd()), unix.CLONE_NEWNET) == nil {
			runtime.UnlockOSThread()
		}
		ch <- result{ln, err}
	}()
	r := <-ch
	return r.ln, r.err
}

// ClientConfig is a client profile for this server.
func (s *Server) ClientConfig(withAuth bool) string {
	return s.PKI.ClientConfig(s.Host, s.Port, s.Proto, withAuth)
}
