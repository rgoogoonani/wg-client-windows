package split

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/rgoogoonani/wg-client-windows/internal/store"
)

// DNSConfig configures the resolver of the capture adapter.
type DNSConfig struct {
	// VPN resolvers are reached through the tunnel (the config's DNS).
	VPN []netip.AddrPort
	// Direct resolvers answer bypassed domains over the physical network.
	Direct []netip.AddrPort
	// BypassSuffixes are domain suffixes resolved (and then routed)
	// directly when Rules.IranDomains is set, e.g. ".ir".
	BypassSuffixes []string
}

// DefaultBypassSuffixes are the Iranian domains.
var DefaultBypassSuffixes = []string{".ir", ".ایران"}

type dnsProxy struct {
	e   *Engine
	cfg DNSConfig
}

func newDNSProxy(e *Engine, cfg DNSConfig) *dnsProxy {
	if len(cfg.VPN) == 0 {
		cfg.VPN = []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort("8.8.8.8:53")}
	}
	if len(cfg.Direct) == 0 {
		cfg.Direct = []netip.AddrPort{netip.MustParseAddrPort("178.22.122.100:53"), netip.MustParseAddrPort("1.1.1.1:53")}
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
	direct := d.bypassed(question.Name.String())
	servers, dialer := d.cfg.VPN, d.e.opts.VPN
	if direct {
		servers, dialer = d.cfg.Direct, d.e.opts.Direct
	}
	var lastErr error
	for _, s := range servers {
		resp, err := exchange(dialer, s, q, tcp)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", s, err)
			continue
		}
		if direct {
			d.learn(resp)
		}
		return resp
	}
	via := "vpn"
	if direct {
		via = "direct"
	}
	d.e.logErr("split: DNS for %s via %s failed: %v", question.Name.String(), via, lastErr)
	// Only some programs use the VPN: when it cannot answer, the rest of
	// the computer still needs names, so ask directly rather than cut
	// every program off.
	if !direct && d.e.rules.Load().Mode == store.SplitInclude {
		for _, s := range d.cfg.Direct {
			if resp, err := exchange(d.e.opts.Direct, s, q, tcp); err == nil {
				return resp
			}
		}
	}
	return servfail(h, question)
}

func exchange(dialer Dialer, server netip.AddrPort, q []byte, tcp bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if !tcp {
		c, err := dialer.DialContext(ctx, "udp", server.String())
		if err == nil {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(2500 * time.Millisecond))
			if _, err = c.Write(q); err == nil {
				buf := make([]byte, 4096)
				var n int
				if n, err = c.Read(buf); err == nil {
					resp := buf[:n]
					// Retry over TCP when truncated.
					if len(resp) > 3 && resp[2]&0x02 == 0 {
						return resp, nil
					}
				}
			}
		}
	}
	c, err := dialer.DialContext(ctx, "tcp", server.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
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

// learn records A/AAAA answers so connections to them go direct.
func (d *dnsProxy) learn(resp []byte) {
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
			d.e.learned.Add(netip.AddrFrom4(r.A), ttl)
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return
			}
			d.e.learned.Add(netip.AddrFrom16(r.AAAA), ttl)
		default:
			if err := p.SkipAnswer(); err != nil {
				return
			}
		}
	}
}

func servfail(h dnsmessage.Header, q dnsmessage.Question) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true, RCode: dnsmessage.RCodeServerFailure})
	_ = b.StartQuestions()
	_ = b.Question(q)
	out, _ := b.Finish()
	return out
}
