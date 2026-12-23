package serverdns

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func addrs(ss ...string) (out []netip.Addr) {
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return
}

// dnsServer answers every A query with ip.
func dnsServer(t *testing.T, ip string) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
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
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			if q.Type == dnsmessage.TypeA {
				_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}, dnsmessage.AResource{A: netip.MustParseAddr(ip).As4()})
			}
			msg, _ := b.Finish()
			_, _ = pc.WriteTo(msg, from)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

func noDoH(t *testing.T) {
	old := DoHServers
	DoHServers = nil
	t.Cleanup(func() { DoHServers = old })
}

func quick(t *testing.T) {
	a, b, c := systemHeadStart, dohHeadStart, lookupTimeout
	systemHeadStart, dohHeadStart, lookupTimeout = 30*time.Millisecond, 30*time.Millisecond, 3*time.Second
	t.Cleanup(func() { systemHeadStart, dohHeadStart, lookupTimeout = a, b, c })
}

func TestLookupLiteral(t *testing.T) {
	for in, want := range map[string]string{"[2001:db8::1]": "2001:db8::1", "::ffff:192.0.2.1": "192.0.2.1", "192.0.2.7": "192.0.2.7"} {
		got, err := (&Resolver{}).Lookup(context.Background(), in)
		if err != nil || len(got) != 1 || got[0].String() != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
}

func TestLookupSystemFirst(t *testing.T) {
	noDoH(t)
	r := &Resolver{System: func(context.Context, string) ([]netip.Addr, error) {
		return addrs("2001:db8::5", "192.0.2.5"), nil
	}}
	got, err := r.Lookup(context.Background(), "vpn.example")
	if err != nil || len(got) != 2 || got[0] != netip.MustParseAddr("192.0.2.5") {
		t.Fatalf("IPv4 should come first: %v %v", got, err)
	}
}

// While a dead tunnel owns the system's DNS, its queries hang: the server's
// name must still be found, over the physical network.
func TestLookupWhileSystemHangs(t *testing.T) {
	quick(t)
	noDoH(t)
	srv := dnsServer(t, "192.0.2.9")
	dialed := make(chan string, 10)
	r := &Resolver{
		System: func(ctx context.Context, _ string) ([]netip.Addr, error) { <-ctx.Done(); return nil, ctx.Err() },
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed <- addr
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
		Servers: func() []netip.AddrPort { return []netip.AddrPort{srv} },
	}
	start := time.Now()
	got, err := r.Lookup(context.Background(), "vpn.example")
	if err != nil || got[0] != netip.MustParseAddr("192.0.2.9") {
		t.Fatalf("%v %v", got, err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v", d)
	}
	if a := <-dialed; a != srv.String() {
		t.Errorf("asked %s", a)
	}
}

func TestLookupHijackedAnswerUsesDoH(t *testing.T) {
	quick(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("name") != "vpn.example" {
			t.Errorf("query %s", r.URL)
		}
		_, _ = w.Write([]byte(`{"Answer":[{"type":5,"data":"x."},{"type":1,"data":"192.0.2.44"}]}`))
	}))
	defer srv.Close()
	old := DoHServers
	DoHServers = []string{srv.URL}
	defer func() { DoHServers = old }()
	r := &Resolver{System: func(context.Context, string) ([]netip.Addr, error) { return addrs("10.10.34.35"), nil }}
	got, err := r.Lookup(context.Background(), "vpn.example")
	if err != nil || len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.44") {
		t.Fatalf("%v %v", got, err)
	}
}

func TestLookupKeepsLastAddresses(t *testing.T) {
	quick(t)
	noDoH(t)
	fail := false
	r := &Resolver{System: func(context.Context, string) ([]netip.Addr, error) {
		if fail {
			return nil, errors.New("no network")
		}
		return addrs("192.0.2.1"), nil
	}}
	if _, err := r.Lookup(context.Background(), "a.example"); err != nil {
		t.Fatal(err)
	}
	fail = true
	if got, err := r.Lookup(context.Background(), "a.example"); err != nil || got[0] != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := r.Lookup(context.Background(), "b.example"); err == nil || err.Error() != "no network" {
		t.Fatalf("an unknown name must fail with the system's reason, got %v", err)
	}
}
