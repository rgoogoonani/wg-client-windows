// Command ovpnlab turns a Linux machine (WSL on a Windows test machine) into
// a small internet behind OpenVPN servers, for end-to-end tests of the
// installed Windows program:
//
//   - "udp" on port 1194 checks certificates, "login" on TCP port 1195 also
//     a name and password. Both send everything through the VPN and announce
//     a DNS server.
//   - Behind them, 1.1.1.1, 8.8.8.8 and 203.0.113.1 are this machine. Its web
//     server tells the address it was called from, so a caller sees whether
//     it came through the VPN or reached the real 1.1.1.1.
//   - Port 8081 (not through the VPN) hands out the client configs
//     (/udp.ovpn, /login.ovpn) and stops a server for a while
//     (/down?server=udp&for=10s).
//
// It needs root, openvpn and /dev/net/tun.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/rgoogoonani/wg-client-windows/internal/testutil/ovpnserver"
)

const (
	dnsIP = "203.0.113.53"
	webIP = "203.0.113.1"
)

type server struct {
	name, conf, client string
	mu                 sync.Mutex
	cmd                *exec.Cmd
	down               time.Time
}

func main() {
	log.SetFlags(log.Ltime)
	host := flag.String("host", "", "address clients reach this machine at (default: the one of eth0)")
	flag.Parse()
	if *host == "" {
		*host = ownAddress()
	}
	for _, ip := range []string{webIP, dnsIP, "1.1.1.1", "8.8.8.8"} {
		if out, err := exec.Command("ip", "addr", "replace", ip+"/32", "dev", "lo").CombinedOutput(); err != nil {
			log.Fatalf("adding %s: %v %s", ip, err, out)
		}
	}
	dir, err := os.MkdirTemp("", "ovpnlab")
	if err != nil {
		log.Fatal(err)
	}
	pki, err := ovpnserver.NewPKI()
	if err != nil {
		log.Fatal(err)
	}
	auth := filepath.Join(dir, "auth.sh")
	script := "#!/bin/sh\n[ \"$(sed -n 1p \"$1\")\" = alice ] && [ \"$(sed -n 2p \"$1\")\" = 'p@ss \"w0rd\\' ]\n"
	if err := os.WriteFile(auth, []byte(script), 0o700); err != nil {
		log.Fatal(err)
	}
	push := []string{"redirect-gateway def1 autolocal", "dhcp-option DNS " + dnsIP, "block-outside-dns"}
	servers := map[string]*server{}
	for _, s := range []struct {
		name string
		o    ovpnserver.ServerOptions
	}{
		{"udp", ovpnserver.ServerOptions{Port: 1194, Subnet: "10.98.1.0 255.255.255.0", Push: push}},
		{"login", ovpnserver.ServerOptions{Port: 1195, Proto: "tcp", Subnet: "10.98.2.0 255.255.255.0", Push: push, AuthScript: auth}},
	} {
		conf := filepath.Join(dir, s.name+".conf")
		if err := os.WriteFile(conf, []byte(pki.ServerConfig(s.o)), 0o600); err != nil {
			log.Fatal(err)
		}
		srv := &server{name: s.name, conf: conf, client: pki.ClientConfig(*host, s.o.Port, s.o.Proto, s.o.AuthScript != "")}
		servers[s.name] = srv
		go srv.keepRunning()
	}

	go serveDNS()
	go func() {
		log.Fatal(http.ListenAndServe(":80", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			from, _, _ := net.SplitHostPort(r.RemoteAddr)
			log.Printf("web: %s asks for http://%s%s", from, r.Host, r.URL.Path)
			if r.URL.Path == "/generate_204" {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			fmt.Fprintf(w, "lab sees %s\n", from)
		})))
	}()
	mux := http.NewServeMux()
	for name, s := range servers {
		mux.HandleFunc("/"+name+".ovpn", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, s.client) })
	}
	mux.HandleFunc("/down", func(w http.ResponseWriter, r *http.Request) {
		d, err := time.ParseDuration(r.FormValue("for"))
		s := servers[r.FormValue("server")]
		if err != nil || s == nil {
			http.Error(w, "server or time missing", http.StatusBadRequest)
			return
		}
		s.stop(d)
	})
	log.Printf("lab ready at %s", *host)
	log.Fatal(http.ListenAndServe(":8081", mux))
}

// ownAddress is the machine's address in the network it shares with the client.
func ownAddress() string {
	ifc, err := net.InterfaceByName("eth0")
	if err != nil {
		log.Fatal(err)
	}
	addrs, _ := ifc.Addrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
			return p.Addr().String()
		}
	}
	log.Fatal("eth0 has no IPv4 address")
	return ""
}

func (s *server) keepRunning() {
	for {
		s.mu.Lock()
		wait := time.Until(s.down)
		s.mu.Unlock()
		if wait > 0 {
			time.Sleep(wait)
			continue
		}
		cmd := exec.Command("openvpn", "--config", s.conf)
		out, err := cmd.StdoutPipe()
		if err == nil {
			cmd.Stderr = cmd.Stdout
			err = cmd.Start()
		}
		if err != nil {
			log.Fatalf("starting openvpn: %v", err)
		}
		s.mu.Lock()
		s.cmd = cmd
		s.mu.Unlock()
		for sc := bufio.NewScanner(out); sc.Scan(); {
			log.Printf("%s: %s", s.name, sc.Text())
		}
		log.Printf("%s: ended: %v", s.name, cmd.Wait())
		time.Sleep(200 * time.Millisecond)
	}
}

// stop ends the server like a crash (clients are not told) and keeps it off.
func (s *server) stop(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.down = time.Now().Add(d)
	if s.cmd != nil {
		_ = s.cmd.Process.Kill()
	}
}

// serveDNS knows only names that exist behind the VPN. public.test is the
// real 1.1.1.1 for programs that go around the VPN.
func serveDNS() {
	names := map[string]string{"lab.test.": webIP, "cp.cloudflare.com.": webIP, "public.test.": "1.1.1.1"}
	c, err := net.ListenPacket("udp4", dnsIP+":53")
	if err != nil {
		log.Fatal(err)
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			log.Fatal(err)
		}
		var q dnsmessage.Message
		if q.Unpack(buf[:n]) != nil || len(q.Questions) == 0 {
			continue
		}
		q.Response, q.RecursionAvailable, q.Additionals = true, true, nil
		ip, ok := names[strings.ToLower(q.Questions[0].Name.String())]
		if !ok {
			q.RCode = dnsmessage.RCodeNameError
		} else if q.Questions[0].Type == dnsmessage.TypeA {
			q.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 1},
				Body:   &dnsmessage.AResource{A: netip.MustParseAddr(ip).As4()},
			}}
		}
		log.Printf("dns: %s asks for %s %s (known: %v)", from, q.Questions[0].Name, q.Questions[0].Type, ok)
		if b, err := q.Pack(); err == nil {
			_, _ = c.WriteTo(b, from)
		}
	}
}
