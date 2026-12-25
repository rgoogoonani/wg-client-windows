// Package awgserver runs a tiny AmneziaWG server entirely in user space.
// It is used by tests and by the Windows end-to-end test harness: the
// server listens for UDP on a local address and serves HTTP inside the
// tunnel at 10.99.0.1:80.
package awgserver

import (
	"golang.org/x/net/dns/dnsmessage"

	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"golang.org/x/crypto/curve25519"

	"github.com/rgoogoonani/wg-client-windows/internal/udpbind"
)

// Obfuscation are AmneziaWG parameters shared by server and client.
type Obfuscation struct {
	Jc, Jmin, Jmax int
	S1, S2, S3, S4 int
	H1, H2, H3, H4 string
}

// DefaultObfuscation is a typical AmneziaWG 2.0 style parameter set.
var DefaultObfuscation = Obfuscation{
	Jc: 4, Jmin: 40, Jmax: 70,
	S1: 52, S2: 62, S3: 33, S4: 17,
	H1: "1234567-1234667", H2: "2234567-2234667", H3: "3234567", H4: "4234567-4234967",
}

// Server is a running test server.
type Server struct {
	ServerAddr   netip.Addr // address inside the tunnel (10.99.0.1)
	ClientAddr   netip.Addr // address assigned to the client (10.99.0.2)
	Endpoint     netip.AddrPort
	ClientConfig string // wg-quick config for the client
	dev          *device.Device
	http         *http.Server
}

func genKey() (priv, pub [32]byte) {
	_, _ = rand.Read(priv[:])
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	curve25519.ScalarBaseMult(&pub, &priv)
	return
}

func b64(k [32]byte) string { return base64.StdEncoding.EncodeToString(k[:]) }

// Body is the HTTP response body served inside the tunnel.
const Body = "hello from inside the AmneziaWG tunnel"

// Start launches a server listening on listenIP (e.g. 127.0.0.1) at a
// random UDP port. allowedIPs is written into the client config (for
// example "10.99.0.0/24").
func Start(listenIP string, obf Obfuscation, allowedIPs string) (*Server, error) {
	sPriv, sPub := genKey()
	cPriv, cPub := genKey()
	serverIP := netip.MustParseAddr("10.99.0.1")
	clientIP := netip.MustParseAddr("10.99.0.2")

	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{serverIP}, []netip.Addr{serverIP}, 1280)
	if err != nil {
		return nil, err
	}
	dev := device.NewDevice(tdev, udpbind.New(), device.NewLogger(device.LogLevelError, "awg-server: "))
	var uapi strings.Builder
	port, err := freeUDPPort(listenIP)
	if err != nil {
		dev.Close()
		return nil, err
	}
	fmt.Fprintf(&uapi, "private_key=%s\nlisten_port=%d\n", hex.EncodeToString(sPriv[:]), port)
	writeObf(&uapi, obf, false)
	fmt.Fprintf(&uapi, "public_key=%s\nallowed_ip=%s/32\n", hex.EncodeToString(cPub[:]), clientIP)
	if err := dev.IpcSet(uapi.String()); err != nil {
		dev.Close()
		return nil, err
	}
	// Someone else may have taken the port meanwhile. Then the sockets do
	// not open, and the next try gets any free port.
	if dev.Up() != nil {
		if err := dev.Up(); err != nil {
			dev.Close()
			return nil, err
		}
	}
	if conf, err := dev.IpcGet(); err == nil {
		for line := range strings.Lines(conf) {
			if v, ok := strings.CutPrefix(line, "listen_port="); ok {
				fmt.Sscan(v, &port)
			}
		}
	}
	ep, err := netip.ParseAddrPort(net.JoinHostPort(listenIP, fmt.Sprint(port)))
	if err != nil {
		dev.Close()
		return nil, fmt.Errorf("server port: %v", err)
	}

	ln, err := tnet.ListenTCP(&net.TCPAddr{Port: 80})
	if err != nil {
		dev.Close()
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, Body) })
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 64<<10)
		for i := 0; i < 32; i++ { // 2 MiB
			w.Write(buf)
		}
	})
	hs := &http.Server{Handler: mux}
	go hs.Serve(ln)

	// UDP echo beacon (like Amazon GameLift ping beacons).
	echo, err := tnet.ListenUDPAddrPort(netip.AddrPortFrom(serverIP, EchoPort))
	if err != nil {
		dev.Close()
		return nil, err
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			echo.WriteTo(buf[:n], from)
		}
	}()
	// A peer that tells the address it sees, and writes from a second port
	// too (like a game's matchmaking server and a player).
	who, err := tnet.ListenUDPAddrPort(netip.AddrPortFrom(serverIP, WhoPort))
	if err != nil {
		dev.Close()
		return nil, err
	}
	other, err := tnet.ListenUDPAddrPort(netip.AddrPortFrom(serverIP, WhoPort+1))
	if err != nil {
		dev.Close()
		return nil, err
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			_, from, err := who.ReadFrom(buf)
			if err != nil {
				return
			}
			who.WriteTo([]byte(from.String()), from)
			other.WriteTo([]byte("hello from another port"), from)
		}
	}()
	// Minimal DNS server answering DNSNames.
	dnsConn, err := tnet.ListenUDPAddrPort(netip.AddrPortFrom(serverIP, 53))
	if err != nil {
		dev.Close()
		return nil, err
	}
	go serveDNS(dnsConn)

	var cfg strings.Builder
	fmt.Fprintf(&cfg, "[Interface]\nPrivateKey = %s\nAddress = %s/32\nDNS = %s\nMTU = 1280\n", b64(cPriv), clientIP, serverIP)
	writeObf(&cfg, obf, true)
	fmt.Fprintf(&cfg, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\nEndpoint = %s\nPersistentKeepalive = 5\n", b64(sPub), allowedIPs, ep)

	return &Server{ServerAddr: serverIP, ClientAddr: clientIP, Endpoint: ep, ClientConfig: cfg.String(), dev: dev, http: hs}, nil
}

func freeUDPPort(ip string) (int, error) {
	c, err := net.ListenPacket("udp", net.JoinHostPort(ip, "0"))
	if err != nil {
		return 0, err
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port, nil
}

func writeObf(b *strings.Builder, o Obfuscation, quick bool) {
	kv := func(k string, v any) {
		if quick {
			fmt.Fprintf(b, "%s = %v\n", strings.ToUpper(k[:1])+k[1:], v)
		} else {
			fmt.Fprintf(b, "%s=%v\n", k, v)
		}
	}
	if o.Jc > 0 {
		kv("jc", o.Jc)
		kv("jmin", o.Jmin)
		kv("jmax", o.Jmax)
	}
	for i, s := range []int{o.S1, o.S2, o.S3, o.S4} {
		if s > 0 {
			kv(fmt.Sprintf("s%d", i+1), s)
		}
	}
	for i, h := range []string{o.H1, o.H2, o.H3, o.H4} {
		if h != "" {
			kv(fmt.Sprintf("h%d", i+1), h)
		}
	}
}

// EchoPort is the UDP echo beacon port inside the tunnel.
const EchoPort = 7770

// WhoPort answers with the address it sees, and says hello from WhoPort+1.
const WhoPort = 7771

// DNSNames are answered by the DNS server inside the tunnel.
var DNSNames = map[string]netip.Addr{"game.test.": netip.MustParseAddr("10.99.0.1")}

func serveDNS(c net.PacketConn) {
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		h, err := p.Start(buf[:n])
		if err != nil {
			continue
		}
		q, err := p.Question()
		if err != nil {
			continue
		}
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionAvailable: true})
		b.EnableCompression()
		_ = b.StartQuestions()
		_ = b.Question(q)
		addr, ok := DNSNames[strings.ToLower(q.Name.String())]
		if !ok {
			b = dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RCode: dnsmessage.RCodeNameError})
			_ = b.StartQuestions()
			_ = b.Question(q)
		} else if q.Type == dnsmessage.TypeA {
			_ = b.StartAnswers()
			_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: addr.As4()})
		}
		out, err := b.Finish()
		if err == nil {
			c.WriteTo(out, from)
		}
	}
}

// Close stops the server.
func (s *Server) Close() {
	s.http.Close()
	s.dev.Close()
}
