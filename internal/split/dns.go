package split

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/rgoogoonani/wg-client-windows/internal/store"
)

// DNSConfig configures the resolver of the capture adapter. The server
// lists are functions because they change while the engine runs: with the
// physical network, and with what the VPN server announces.
type DNSConfig struct {
	// VPN resolvers are reached through the tunnel (nil: public ones; an
	// empty list: the tunnel reaches none, so names are asked directly).
	VPN func() []netip.AddrPort
	// Direct resolvers answer bypassed domains over the physical network.
	Direct func() []netip.AddrPort
	// BypassSuffixes are domain suffixes resolved (and then routed)
	// directly when Rules.IranDomains is set, e.g. ".ir".
	BypassSuffixes []string
	// NoIPv6 answers IPv6 questions with "no address": the capture adapter
	// carries IPv4 only, and programs should not try the rest first.
	NoIPv6 bool
}

// Servers is a fixed server list for DNSConfig.
func Servers(list ...netip.AddrPort) func() []netip.AddrPort {
	return func() []netip.AddrPort { return list }
}

// DefaultBypassSuffixes are the Iranian domains.
var DefaultBypassSuffixes = []string{".ir", ".ایران", ".xn--mgba3a4f16a"}

var (
	// DefaultVPNDNS are used when a VPN announces no DNS servers.
	DefaultVPNDNS    = []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort("8.8.8.8:53")}
	defaultDirectDNS = []netip.AddrPort{netip.MustParseAddrPort("178.22.122.100:53"), netip.MustParseAddrPort("1.1.1.1:53")}
)

type dnsProxy struct {
	e   *Engine
	cfg DNSConfig
	// vpnFailing is set while the VPN's DNS does not answer.
	vpnFailing atomic.Bool
}

func newDNSProxy(e *Engine, cfg DNSConfig) *dnsProxy {
	if cfg.VPN == nil {
		cfg.VPN = Servers(DefaultVPNDNS...)
	}
	direct := cfg.Direct
	cfg.Direct = func() []netip.AddrPort {
		if direct != nil {
			if l := direct(); len(l) > 0 {
				return l
			}
		}
		return defaultDirectDNS
	}
	if cfg.BypassSuffixes == nil {
		cfg.BypassSuffixes = DefaultBypassSuffixes
	}
	return &dnsProxy{e: e, cfg: cfg}
}

func (d *dnsProxy) serveUDP(c net.Conn) {
	defer c.Close()
	buf := make([]byte, 4096)
	for {
		_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			if resp := d.answer(q, false); resp != nil {
				c.Write(resp)
			}
		}()
	}
}

func (d *dnsProxy) serveTCP(c net.Conn) {
	defer c.Close()
	for {
		_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		resp := d.answer(q, true)
		if resp == nil {
			return
		}
		out := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(out, uint16(len(resp)))
		copy(out[2:], resp)
		if _, err := c.Write(out); err != nil {
			return
		}
	}
}

// bypassed reports whether name is resolved and routed directly.
func (d *dnsProxy) bypassed(name string) bool {
	if !d.e.rules.Load().IranDomains {
		return false
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, s := range d.cfg.BypassSuffixes {
		if strings.HasSuffix(name, s) || name == strings.TrimPrefix(s, ".") {
			return true
		}
	}
	return false
}

// answer resolves one query and returns the response (nil to drop).
func (d *dnsProxy) answer(q []byte, tcp bool) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil
	}
	question, err := p.Question()
	if err != nil {
		return nil
	}
	if question.Type == dnsmessage.TypeAAAA && d.cfg.NoIPv6 {
		return reply(h, question, dnsmessage.RCodeSuccess)
	}
	bypass := d.bypassed(question.Name.String())
	servers := d.cfg.VPN()
	var resp []byte
	switch {
	case bypass || len(servers) == 0:
		if resp, err = d.ask(d.e.opts.Direct, d.cfg.Direct(), q, tcp); err != nil {
			d.e.logErr("split: DNS for %s via direct failed: %v", question.Name.String(), err)
			break
		}
		if bypass {
			d.learn(resp)
		}
	case d.e.rules.Load().Mode == store.SplitInclude:
		resp = d.askEither(question.Name.String(), servers, q, tcp)
	default:
		if resp, err = d.ask(d.e.opts.VPN, servers, q, tcp); err != nil {
			d.e.logErr("split: DNS for %s via vpn failed: %v", question.Name.String(), err)
		}
	}
	if resp == nil {
		return reply(h, question, dnsmessage.RCodeServerFailure)
	}
	return resp
}

// Timing of DNS lookups (variables so tests can shorten them).
var (
	dnsTimeout = 6 * time.Second
	// dnsNext starts the next server (or the same one again: a lost packet)
	// while the earlier ones may still answer.
	dnsNext = time.Second
	// dnsPatience is how long a VPN answer is preferred over a direct one.
	dnsPatience = 1200 * time.Millisecond
)

// ask queries the servers one after another, each a little later than the
// one before, and returns the first answer.
func (d *dnsProxy) ask(dialer Dialer, servers []netip.AddrPort, q []byte, tcp bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
	defer cancel()
	type answer struct {
		resp []byte
		err  error
	}
	if len(servers) == 1 {
		servers = []netip.AddrPort{servers[0], servers[0]}
	}
	results := make(chan answer, len(servers))
	next, running := 0, 0
	start := func() {
		s := servers[next]
		next++
		running++
		go func() {
			resp, err := exchange(ctx, dialer, s, q, tcp)
			if err != nil {
				err = fmt.Errorf("%s: %w", s, err)
			}
			results <- answer{resp, err}
		}()
	}
	err := errors.New("no DNS server")
	if len(servers) > 0 {
		start()
	}
	t := time.NewTicker(dnsNext)
	defer t.Stop()
	for running > 0 {
		select {
		case a := <-results:
			if a.err == nil {
				return a.resp, nil
			}
			err = a.err
			running--
			if next < len(servers) {
				start()
			}
		case <-t.C:
			if next < len(servers) {
				start()
			}
		}
	}
	return nil, err
}

// askEither is used while only some programs use the VPN: when the VPN
// cannot answer (soon), the rest of the computer still needs names, so ask
// directly rather than cut every program off. The same goes for names the
// VPN does not know: the router or an office server may.
func (d *dnsProxy) askEither(name string, servers []netip.AddrPort, q []byte, tcp bool) []byte {
	vpn := make(chan []byte, 1)
	go func() {
		resp, err := d.ask(d.e.opts.VPN, servers, q, tcp)
		if err != nil && !d.vpnFailing.Load() {
			d.e.logErr("split: DNS for %s via vpn failed: %v", name, err)
		}
		d.vpnFailing.Store(err != nil)
		vpn <- resp
	}()
	patience := dnsPatience
	if d.vpnFailing.Load() {
		patience /= 10
	}
	t := time.NewTimer(patience)
	defer t.Stop()
	var no []byte // "no such name", says the VPN
	select {
	case resp := <-vpn:
		if nameExists(resp) {
			return resp
		}
		no, vpn = resp, nil
	case <-t.C:
	}
	direct := make(chan []byte, 1)
	go func() {
		resp, _ := d.ask(d.e.opts.Direct, d.cfg.Direct(), q, tcp)
		direct <- resp
	}()
	better := func(resp []byte) []byte {
		if resp == nil || no != nil && !nameExists(resp) {
			return no
		}
		return resp
	}
	var fallback []byte
	t.Reset(patience)
	late := false
	for {
		select {
		case resp := <-vpn:
			if nameExists(resp) {
				return resp
			}
			if no, vpn = resp, nil; direct == nil {
				return better(fallback)
			}
		case resp := <-direct:
			direct = nil
			if vpn == nil || late && resp != nil {
				return better(resp)
			}
			fallback = resp
		case <-t.C:
			late = true
			if fallback != nil {
				return fallback
			}
		}
	}
}

// nameExists reports whether resp is an answer other than "no such name".
func nameExists(resp []byte) bool {
	return resp != nil && dnsmessage.RCode(resp[3]&0xf) != dnsmessage.RCodeNameError
}

func exchange(ctx context.Context, dialer Dialer, server netip.AddrPort, q []byte, tcp bool) ([]byte, error) {
	if !tcp {
		if resp, err := exchangeUDP(ctx, dialer, server, q); err == nil {
			return resp, nil
		}
	}
	c, err := dialer.DialContext(ctx, "tcp", server.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	msg := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(msg, uint16(len(q)))
	copy(msg[2:], q)
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, err
	}
	if len(resp) < 12 {
		return nil, errors.New("short DNS response")
	}
	return resp, nil
}

func exchangeUDP(ctx context.Context, dialer Dialer, server netip.AddrPort, q []byte) ([]byte, error) {
	c, err := dialer.DialContext(ctx, "udp", server.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()
	_ = c.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if n < 12 || buf[0] != q[0] || buf[1] != q[1] {
			continue // not the answer to this question
		}
		if buf[2]&0x02 != 0 {
			return nil, errors.New("truncated") // ask over TCP
		}
		return buf[:n], nil
	}
}

// learn records the answer's addresses so connections to them go direct.
func (d *dnsProxy) learn(resp []byte) {
	eachAddress(resp, func(a netip.Addr, ttl time.Duration) { d.e.learned.Add(a, ttl) })
}

// eachAddress calls fn for the addresses in a DNS answer.
func eachAddress(resp []byte, fn func(a netip.Addr, ttl time.Duration)) {
	var p dnsmessage.Parser
	if _, err := p.Start(resp); err != nil {
		return
	}
	if err := p.SkipAllQuestions(); err != nil {
		return
	}
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			return
		}
		ttl := time.Duration(h.TTL) * time.Second
		switch h.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return
			}
			fn(netip.AddrFrom4(r.A), ttl)
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return
			}
			fn(netip.AddrFrom16(r.AAAA), ttl)
		default:
			if err := p.SkipAnswer(); err != nil {
				return
			}
		}
	}
}

// reply answers q without any record.
func reply(h dnsmessage.Header, q dnsmessage.Question, code dnsmessage.RCode) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true, RCode: code})
	_ = b.StartQuestions()
	_ = b.Question(q)
	out, _ := b.Finish()
	return out
}

// LookupVPN returns the IPv4 addresses of host, asked through the VPN.
func (e *Engine) LookupVPN(ctx context.Context, host string) ([]netip.Addr, error) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	q, err := b.Finish()
	if err != nil {
		return nil, err
	}
	servers := e.dns.cfg.VPN()
	type answer struct {
		resp []byte
		err  error
	}
	got := make(chan answer, 1)
	go func() {
		resp, err := e.dns.ask(e.opts.VPN, servers, q, false)
		got <- answer{resp, err}
	}()
	select {
	case a := <-got:
		if a.err != nil {
			return nil, a.err
		}
		var addrs []netip.Addr
		eachAddress(a.resp, func(a netip.Addr, _ time.Duration) { addrs = append(addrs, a) })
		if len(addrs) > 0 {
			return addrs, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
