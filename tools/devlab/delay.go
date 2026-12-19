package main

import (
	"context"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/gameping"
)

// labDelay is a round trip delay with normally distributed jitter.
type labDelay struct{ base, jitter time.Duration }

func (d labDelay) sample() time.Duration {
	v := d.base + time.Duration(rand.NormFloat64()*float64(d.jitter))
	return max(v, d.base/4)
}

// delayProber adds the lab delay of a destination to direct measurements,
// so the path monitor sees a router, an "Iran" hop and servers with
// realistic latency on a single machine.
type delayProber struct {
	gameping.Prober
	delays map[netip.Addr]labDelay
}

func (p delayProber) add(ctx context.Context, ip netip.Addr, rtt time.Duration, err error) (time.Duration, error) {
	d, ok := p.delays[ip.Unmap()]
	if !ok || (err != nil && rtt == 0) {
		return rtt, err
	}
	extra := d.sample()
	select {
	case <-time.After(extra):
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	return rtt + extra, err
}

func (p delayProber) Ping(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, error) {
	rtt, err := p.Prober.Ping(ctx, ip, timeout)
	return p.add(ctx, ip, rtt, err)
}

func (p delayProber) Connect(ctx context.Context, ap netip.AddrPort, timeout time.Duration) (time.Duration, error) {
	rtt, err := p.Prober.Connect(ctx, ap, timeout)
	return p.add(ctx, ap.Addr(), rtt, err)
}

func (p delayProber) UDPEcho(ctx context.Context, ap netip.AddrPort, timeout time.Duration) (time.Duration, error) {
	rtt, err := p.Prober.UDPEcho(ctx, ap, timeout)
	return p.add(ctx, ap.Addr(), rtt, err)
}

// startRelay forwards UDP datagrams between clients and target, delaying
// each direction by half of the round trip delay.
func startRelay(ip string, target netip.AddrPort, d labDelay) (netip.AddrPort, error) {
	ln, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(ip), 0)))
	if err != nil {
		return netip.AddrPort{}, err
	}
	half := labDelay{d.base / 2, d.jitter / 2}
	var mu sync.Mutex
	ups := map[netip.AddrPort]*net.UDPConn{}
	upstream := func(from netip.AddrPort) (*net.UDPConn, error) {
		mu.Lock()
		defer mu.Unlock()
		if c, ok := ups[from]; ok {
			return c, nil
		}
		c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(target))
		if err != nil {
			return nil, err
		}
		ups[from] = c
		go func() {
			buf := make([]byte, 65535)
			for {
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				pkt := append([]byte(nil), buf[:n]...)
				time.AfterFunc(half.sample(), func() { _, _ = ln.WriteToUDPAddrPort(pkt, from) })
			}
		}()
		return c, nil
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := ln.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			up, err := upstream(from)
			if err != nil {
				continue
			}
			pkt := append([]byte(nil), buf[:n]...)
			time.AfterFunc(half.sample(), func() { _, _ = up.Write(pkt) })
		}
	}()
	return netip.AddrPortFrom(netip.MustParseAddr(ip), uint16(ln.LocalAddr().(*net.UDPAddr).Port)), nil
}

// browse imitates someone using the connection: downloads of varying size
// through the active tunnel, so the live speed chart and usage move.
func browse(ctx context.Context, active func() (dialer, bool)) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for i := 0; ; i++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		d, ok := active()
		if !ok {
			continue
		}
		// A slow wave with bursts: 0.2 to about 2 MB per second.
		size := int64(200_000 + 900_000*(1+math.Sin(float64(i)/9)) + rand.Float64()*400_000)
		go fetch(ctx, d, size)
	}
}

type dialer func(ctx context.Context, network, addr string) (net.Conn, error)

func fetch(ctx context.Context, d dialer, size int64) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tr := &http.Transport{DialContext: d}
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://10.99.0.1/big", nil)
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, size)
	// A small upload-like request so both directions show.
	if c, err := d(ctx, "tcp", "10.99.0.1:80"); err == nil {
		_, _ = c.Write(make([]byte, size/12))
		c.Close()
	}
}
