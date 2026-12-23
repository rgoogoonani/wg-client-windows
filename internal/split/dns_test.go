package split

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/rgoogoonani/wg-client-windows/internal/store"
)

type failDialer struct{}

func (failDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("tunnel down")
}

// localDNS answers every A question with addr (none: no name exists).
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
			if !addr.IsValid() {
				pc.WriteTo(reply(h, q, dnsmessage.RCodeNameError), from)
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
		VPN:    Servers(netip.MustParseAddrPort("10.99.0.1:53")),
		Direct: Servers(localDNS(t, want)),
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

// hangDialer accepts everything and never answers, like a tunnel whose
// server is gone.
type hangDialer struct{}

func (hangDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	if network == "tcp" {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	a, b := net.Pipe()
	go func() {
		buf := make([]byte, 2000)
		for {
			if _, err := b.Read(buf); err != nil {
				return
			}
		}
	}()
	return a, nil
}

// Questions a test has finished with may still be waiting for a server, so
// the knobs are set once for the whole package.
func TestMain(m *testing.M) {
	dnsTimeout, dnsNext, dnsPatience = 2*time.Second, 100*time.Millisecond, 150*time.Millisecond
	os.Exit(m.Run())
}

func TestDNSDeadTunnelDoesNotDelayOtherPrograms(t *testing.T) {
	want := netip.MustParseAddr("203.0.113.9")
	e := &Engine{opts: Options{VPN: hangDialer{}, Direct: &net.Dialer{}, Logf: t.Logf}}
	d := newDNSProxy(e, DNSConfig{VPN: Servers(netip.MustParseAddrPort("10.99.0.1:53")), Direct: Servers(localDNS(t, want))})
	e.rules.Store(&Rules{Mode: store.SplitInclude})
	start := time.Now()
	if got, _ := answerA(t, d.answer(query(t, "example.com."), false)); got != want {
		t.Fatalf("got %v, want the direct answer", got)
	}
	if el := time.Since(start); el > time.Second {
		t.Errorf("the answer took %v", el)
	}
	// Once the tunnel is known to be dead, names do not wait for it.
	for end := time.Now().Add(5 * time.Second); !d.vpnFailing.Load() && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
	}
	start = time.Now()
	if got, _ := answerA(t, d.answer(query(t, "example.org."), false)); got != want {
		t.Fatalf("got %v, want the direct answer", got)
	}
	if el := time.Since(start); el > 100*time.Millisecond {
		t.Errorf("with a dead tunnel the answer took %v", el)
	}
}

func TestDNSPrefersTheVPNsAnswer(t *testing.T) {
	want := netip.MustParseAddr("203.0.113.1")
	e := &Engine{opts: Options{VPN: &net.Dialer{}, Direct: &net.Dialer{}, Logf: t.Logf}}
	d := newDNSProxy(e, DNSConfig{VPN: Servers(localDNS(t, want)), Direct: Servers(localDNS(t, netip.MustParseAddr("10.10.34.35")))})
	e.rules.Store(&Rules{Mode: store.SplitInclude})
	if got, _ := answerA(t, d.answer(query(t, "discord.com."), false)); got != want {
		t.Fatalf("got %v, want the VPN's answer", got)
	}
}

// The home router and the office know names that the internet does not.
func TestDNSNamesOfTheLocalNetwork(t *testing.T) {
	none, nas := localDNS(t, netip.Addr{}), netip.MustParseAddr("192.168.1.20")
	home := localDNS(t, nas)
	for _, c := range []struct {
		name   string
		mode   string
		direct netip.AddrPort
		want   netip.Addr
		rcode  dnsmessage.RCode
	}{
		{"known at home", store.SplitInclude, home, nas, dnsmessage.RCodeSuccess},
		{"known nowhere", store.SplitInclude, none, netip.Addr{}, dnsmessage.RCodeNameError},
		{"home does not answer", store.SplitInclude, netip.MustParseAddrPort("127.0.0.1:9"), netip.Addr{}, dnsmessage.RCodeNameError},
		{"everything through the VPN", store.SplitExclude, home, netip.Addr{}, dnsmessage.RCodeNameError},
	} {
		e := &Engine{opts: Options{VPN: &net.Dialer{}, Direct: &net.Dialer{}, Logf: t.Logf}}
		d := newDNSProxy(e, DNSConfig{VPN: Servers(none), Direct: Servers(c.direct)})
		e.rules.Store(&Rules{Mode: c.mode})
		if got, rc := answerA(t, d.answer(query(t, "nas.lan."), false)); got != c.want || rc != c.rcode {
			t.Errorf("%s: got %v (%v)", c.name, got, rc)
		}
	}
}

func TestDNSTriesTheNextServerSoon(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	want := netip.MustParseAddr("203.0.113.2")
	e := &Engine{opts: Options{VPN: &net.Dialer{}, Direct: failDialer{}, Logf: t.Logf}}
	d := newDNSProxy(e, DNSConfig{VPN: Servers(netip.MustParseAddrPort(silent.LocalAddr().String()), localDNS(t, want))})
	e.rules.Store(&Rules{Mode: store.SplitOff})
	start := time.Now()
	if got, _ := answerA(t, d.answer(query(t, "example.com."), false)); got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
	if el := time.Since(start); el > time.Second {
		t.Errorf("took %v", el)
	}
}

func TestDNSWithoutServersInTheTunnelAsksDirectly(t *testing.T) {
	want := netip.MustParseAddr("203.0.113.3")
	e := &Engine{opts: Options{VPN: failDialer{}, Direct: &net.Dialer{}, Logf: t.Logf}}
	d := newDNSProxy(e, DNSConfig{VPN: Servers(), Direct: Servers(localDNS(t, want)), NoIPv6: true})
	e.rules.Store(&Rules{Mode: store.SplitOff})
	if got, _ := answerA(t, d.answer(query(t, "example.com."), false)); got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
	// IPv6 is not carried: "no address" at once instead of a dead end.
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 9})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET})
	q, _ := b.Finish()
	if got, rc := answerA(t, d.answer(q, false)); got.IsValid() || rc != dnsmessage.RCodeSuccess {
		t.Errorf("AAAA: %v %v", got, rc)
	}
}

func TestLookupVPN(t *testing.T) {
	want := netip.MustParseAddr("203.0.113.4")
	e := &Engine{opts: Options{VPN: &net.Dialer{}, Direct: failDialer{}, Logf: t.Logf}}
	e.dns = newDNSProxy(e, DNSConfig{VPN: Servers(localDNS(t, want))})
	got, err := e.LookupVPN(context.Background(), "server.example")
	if err != nil || len(got) != 1 || got[0] != want {
		t.Fatalf("got %v, %v", got, err)
	}
}
