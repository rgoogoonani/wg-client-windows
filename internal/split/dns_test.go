package split

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/rgoogoonani/wg-client-windows/internal/store"
)

type failDialer struct{}

func (failDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("tunnel down")
}

// localDNS answers every A question with addr.
func localDNS(t *testing.T, addr netip.Addr) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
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
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true})
			b.StartQuestions()
			b.Question(q)
			b.StartAnswers()
			b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: addr.As4()})
			out, _ := b.Finish()
			pc.WriteTo(out, from)
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

func query(t *testing.T, name string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	q, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func answerA(t *testing.T, resp []byte) (netip.Addr, dnsmessage.RCode) {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.AnswerHeader(); err != nil {
		return netip.Addr{}, h.RCode
	}
	a, err := p.AResource()
	if err != nil {
		return netip.Addr{}, h.RCode
	}
	return netip.AddrFrom4(a.A), h.RCode
}

// With only some programs on the VPN, a VPN that cannot resolve must not
// take name resolution away from the rest of the computer.
func TestDNSFallsBackDirectWhenOnlySomeAppsUseTheVPN(t *testing.T) {
	want := netip.MustParseAddr("203.0.113.9")
	e := &Engine{opts: Options{VPN: failDialer{}, Direct: &net.Dialer{}, Logf: t.Logf}}
	d := newDNSProxy(e, DNSConfig{
		VPN:    []netip.AddrPort{netip.MustParseAddrPort("10.99.0.1:53")},
		Direct: []netip.AddrPort{localDNS(t, want)},
	})

	e.rules.Store(&Rules{Mode: store.SplitInclude})
	if got, rc := answerA(t, d.answer(query(t, "example.com."), false)); got != want {
		t.Fatalf("include mode: got %v (rcode %v), want the direct answer %v", got, rc, want)
	}

	// Every program on the VPN: no leak around it.
	e.rules.Store(&Rules{Mode: store.SplitOff})
	if got, rc := answerA(t, d.answer(query(t, "example.com."), false)); got.IsValid() || rc != dnsmessage.RCodeServerFailure {
		t.Fatalf("all programs: got %v (rcode %v), want SERVFAIL", got, rc)
	}
}
