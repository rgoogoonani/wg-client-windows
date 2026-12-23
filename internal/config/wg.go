// Package config parses and validates the VPN configuration formats the
// client understands: WireGuard / AmneziaWG wg-quick files, OpenVPN .ovpn
// files and Amnezia "vpn://" share keys.
package config

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"
)

// KeyLen is the length in bytes of a Curve25519 key.
const KeyLen = 32

// Key is a WireGuard key (private, public or preshared).
type Key [KeyLen]byte

// IsZero reports whether the key is all zeroes.
func (k Key) IsZero() bool {
	var z Key
	return k == z
}

// Base64 returns the standard base64 form used in wg-quick files.
func (k Key) Base64() string { return base64.StdEncoding.EncodeToString(k[:]) }

// Hex returns the hex form used by the UAPI protocol.
func (k Key) Hex() string { return hex.EncodeToString(k[:]) }

// ParseKey parses a base64 encoded 32 byte key.
func ParseKey(s string) (Key, error) {
	var k Key
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != KeyLen {
		return k, errors.New("invalid key: must be 32 bytes of base64")
	}
	copy(k[:], b)
	return k, nil
}

// Endpoint is a host:port pair. Host may be a DNS name or an IP literal.
type Endpoint struct {
	Host string
	Port uint16
}

// IsEmpty reports whether the endpoint is unset.
func (e Endpoint) IsEmpty() bool { return e.Host == "" }

// String formats the endpoint, bracketing IPv6 literals.
func (e Endpoint) String() string {
	if e.Host == "" {
		return ""
	}
	if strings.Contains(e.Host, ":") {
		return fmt.Sprintf("[%s]:%d", e.Host, e.Port)
	}
	return fmt.Sprintf("%s:%d", e.Host, e.Port)
}

// ParseEndpoint parses "host:port", "[v6]:port" or "v4:port".
func ParseEndpoint(s string) (Endpoint, error) {
	s = strings.TrimSpace(s)
	var host, port string
	if strings.HasPrefix(s, "[") {
		end := strings.LastIndex(s, "]")
		if end < 0 || end+1 >= len(s) || s[end+1] != ':' {
			return Endpoint{}, fmt.Errorf("invalid endpoint %q", s)
		}
		host, port = s[1:end], s[end+2:]
	} else {
		i := strings.LastIndexByte(s, ':')
		if i <= 0 {
			return Endpoint{}, fmt.Errorf("invalid endpoint %q: missing port", s)
		}
		host, port = s[:i], s[i+1:]
		if strings.Contains(host, ":") {
			return Endpoint{}, fmt.Errorf("invalid endpoint %q: IPv6 addresses must be in brackets", s)
		}
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return Endpoint{}, fmt.Errorf("invalid endpoint port in %q", s)
	}
	if host == "" || strings.ContainsAny(host, " \t/\\") {
		return Endpoint{}, fmt.Errorf("invalid endpoint host in %q", s)
	}
	return Endpoint{Host: host, Port: uint16(p)}, nil
}

// WGInterface is the [Interface] section of a WireGuard / AmneziaWG config.
type WGInterface struct {
	PrivateKey Key
	Addresses  []netip.Prefix
	ListenPort uint16
	MTU        uint16 // 0 means "use the default"
	DNS        []netip.Addr
	DNSSearch  []string

	// AmneziaWG obfuscation. Zero / empty values mean "not set".
	Jc, Jmin, Jmax         int
	S1, S2, S3, S4         int
	H1, H2, H3, H4         string
	I                      [5]string
	HeaderProtectionKey    *Key
	ContentPaddingAddition string
	RekeyAfterTime         string
	RekeyTimeout           string
	RejectAfterTime        string
	KeepaliveTimeout       string
	MaxHandshakeAttempts   string
	RandomTrailers         *bool
	DisableCookies         *bool
}

// WGPeer is a [Peer] section.
type WGPeer struct {
	PublicKey           Key
	PresharedKey        *Key
	AllowedIPs          []netip.Prefix
	Endpoint            Endpoint
	PersistentKeepalive string // "", "25" or a range like "22-30"
}

// WGConfig is a parsed WireGuard or AmneziaWG configuration.
type WGConfig struct {
	Interface WGInterface
	Peers     []WGPeer
	// Warnings lists harmless problems that were fixed or ignored while parsing.
	Warnings []string
}

// IsAmnezia reports whether any AmneziaWG specific option is in use.
func (c *WGConfig) IsAmnezia() bool {
	i := &c.Interface
	if i.Jc|i.Jmin|i.Jmax|i.S1|i.S2|i.S3|i.S4 != 0 {
		return true
	}
	if i.H1+i.H2+i.H3+i.H4 != "" || i.HeaderProtectionKey != nil || i.ContentPaddingAddition != "" {
		return true
	}
	for _, p := range i.I {
		if p != "" {
			return true
		}
	}
	return i.RandomTrailers != nil || i.DisableCookies != nil ||
		i.RekeyAfterTime+i.RekeyTimeout+i.RejectAfterTime+i.KeepaliveTimeout+i.MaxHandshakeAttempts != ""
}

// Protocol returns ProtoAmneziaWG or ProtoWireGuard.
func (c *WGConfig) Protocol() Protocol {
	if c.IsAmnezia() {
		return ProtoAmneziaWG
	}
	return ProtoWireGuard
}

// HasDefaultRoute reports whether the peers route all IPv4 or IPv6
// traffic, as one range (0.0.0.0/0) or as several that add up to it (the
// common 0.0.0.0/1 with 128.0.0.0/1).
func (c *WGConfig) HasDefaultRoute() (v4, v6 bool) {
	var ranges []netip.Prefix
	for _, p := range c.Peers {
		ranges = append(ranges, p.AllowedIPs...)
	}
	return Covers(ranges, netip.MustParsePrefix("0.0.0.0/0")), Covers(ranges, netip.MustParsePrefix("::/0"))
}

// Covers reports whether the ranges together contain all of p.
func Covers(ranges []netip.Prefix, p netip.Prefix) bool {
	var inside []netip.Prefix
	for _, r := range ranges {
		if r.Addr().Is4() != p.Addr().Is4() || !r.Overlaps(p) {
			continue
		}
		if r.Bits() <= p.Bits() {
			return true
		}
		inside = append(inside, r)
	}
	if len(inside) == 0 {
		return false
	}
	// Both halves have to be covered.
	bits := p.Bits() + 1
	low := netip.PrefixFrom(p.Addr(), bits)
	half := p.Addr().AsSlice()
	half[p.Bits()/8] |= 1 << (7 - p.Bits()%8)
	addr, _ := netip.AddrFromSlice(half)
	return Covers(inside, low) && Covers(inside, netip.PrefixFrom(addr, bits))
}

// ParseError describes a fatal problem on a specific line.
type ParseError struct {
	Line int
	Msg  string
}

func (e *ParseError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
	}
	return e.Msg
}

// normalizeText removes a UTF-8/UTF-16 BOM, converts UTF-16 to UTF-8 and
// normalizes line endings. Config files created on Windows are often UTF-16.
func normalizeText(s string) string {
	b := []byte(s)
	switch {
	case len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE:
		s = decodeUTF16(b[2:], false)
	case len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF:
		s = decodeUTF16(b[2:], true)
	case len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF:
		s = string(b[3:])
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return s
}

func decodeUTF16(b []byte, bigEndian bool) string {
	var sb strings.Builder
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		if bigEndian {
			u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
		} else {
			u = append(u, uint16(b[i+1])<<8|uint16(b[i]))
		}
	}
	for i := 0; i < len(u); i++ {
		r := rune(u[i])
		if r >= 0xD800 && r < 0xDC00 && i+1 < len(u) && u[i+1] >= 0xDC00 && u[i+1] < 0xE000 {
			r = (r-0xD800)<<10 + (rune(u[i+1]) - 0xDC00) + 0x10000
			i++
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

// splitList splits a comma separated list, trimming whitespace and dropping
// empty items.
func splitList(s string) []string {
	parts := strings.Split(s, ",")
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return p, fmt.Errorf("invalid address %q", s)
		}
		return p, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid address %q", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func parseSmallInt(s string, max int) (int, error) {
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || v < 0 || v > max {
		return 0, fmt.Errorf("must be a number between 0 and %d", max)
	}
	return v, nil
}

// validRange validates "a" or "a-b" (a <= b) where both are uint32.
func validRange(s string) bool {
	s = strings.TrimSpace(s)
	lo, hi, isRange := strings.Cut(s, "-")
	a, err := strconv.ParseUint(strings.TrimSpace(lo), 10, 32)
	if err != nil {
		return false
	}
	if !isRange {
		return true
	}
	b, err := strconv.ParseUint(strings.TrimSpace(hi), 10, 32)
	return err == nil && a <= b
}

func parseBool(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	}
	return false, fmt.Errorf("must be true or false")
}

// validSignaturePacket performs a light structural check of an I1..I5 value.
// It returns an error only for values that are certainly malformed.
func validSignaturePacket(s string) error {
	rest := strings.TrimSpace(s)
	if rest == "" {
		return nil
	}
	for rest != "" {
		if rest[0] != '<' {
			return errors.New("signature packet must consist of <...> tags")
		}
		end := strings.IndexByte(rest, '>')
		if end < 0 {
			return errors.New("unterminated tag in signature packet")
		}
		tag := strings.Fields(rest[1:end])
		if len(tag) == 0 {
			return errors.New("empty tag in signature packet")
		}
		if tag[0] == "b" {
			if len(tag) != 2 || !strings.HasPrefix(strings.ToLower(tag[1]), "0x") {
				return errors.New("<b> tag needs a 0x hex value")
			}
			h := tag[1][2:]
			if len(h)%2 != 0 {
				return errors.New("<b> tag hex value must have an even length")
			}
			if _, err := hex.DecodeString(h); err != nil {
				return errors.New("<b> tag has an invalid hex value")
			}
		}
		rest = strings.TrimSpace(rest[end+1:])
	}
	return nil
}

// ParseWG parses a wg-quick style configuration (WireGuard or AmneziaWG).
func ParseWG(text string) (*WGConfig, error) {
	text = normalizeText(text)
	cfg := &WGConfig{}
	const (
		secNone = iota
		secInterface
		secPeer
	)
	section := secNone
	var peer *WGPeer
	sawPrivateKey, sawInterface := false, false
	warned := map[string]bool{}
	warn := func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		if !warned[msg] {
			warned[msg] = true
			cfg.Warnings = append(cfg.Warnings, msg)
		}
	}
	flushPeer := func() {
		if peer != nil {
			cfg.Peers = append(cfg.Peers, *peer)
			peer = nil
		}
	}

	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "[") && strings.HasSuffix(lower, "]") {
			switch strings.TrimSpace(lower[1 : len(lower)-1]) {
			case "interface":
				flushPeer()
				if sawInterface {
					return nil, &ParseError{lineNo, "more than one [Interface] section"}
				}
				sawInterface = true
				section = secInterface
			case "peer":
				flushPeer()
				peer = &WGPeer{}
				section = secPeer
			default:
				return nil, &ParseError{lineNo, fmt.Sprintf("unknown section %s", line)}
			}
			continue
		}
		if section == secNone {
			return nil, &ParseError{lineNo, "line is outside of any section"}
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, &ParseError{lineNo, "expected key = value"}
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])
		fail := func(err error) error {
			return &ParseError{lineNo, fmt.Sprintf("%s: %v", strings.TrimSpace(line[:eq]), err)}
		}
		isI := key == "i1" || key == "i2" || key == "i3" || key == "i4" || key == "i5"
		if val == "" && !isI && key != "headerprotectionkey" && key != "dns" {
			return nil, &ParseError{lineNo, fmt.Sprintf("%s has no value", strings.TrimSpace(line[:eq]))}
		}

		if section == secInterface {
			in := &cfg.Interface
			switch key {
			case "privatekey":
				k, err := ParseKey(val)
				if err != nil {
					return nil, fail(err)
				}
				in.PrivateKey, sawPrivateKey = k, true
			case "address":
				for _, a := range splitList(val) {
					p, err := parsePrefix(a)
					if err != nil {
						return nil, fail(err)
					}
					in.Addresses = append(in.Addresses, p)
				}
			case "listenport":
				p, err := strconv.ParseUint(val, 10, 16)
				if err != nil {
					return nil, fail(errors.New("invalid port"))
				}
				in.ListenPort = uint16(p)
			case "mtu":
				m, err := strconv.ParseUint(val, 10, 16)
				if err != nil || m < 576 || m > 65535 {
					return nil, fail(errors.New("must be between 576 and 65535"))
				}
				in.MTU = uint16(m)
			case "dns":
				for _, d := range splitList(val) {
					if a, err := netip.ParseAddr(d); err == nil {
						in.DNS = append(in.DNS, a.Unmap())
					} else {
						in.DNSSearch = append(in.DNSSearch, d)
					}
				}
			case "jc", "jmin", "jmax":
				v, err := parseSmallInt(val, 65535)
				if err != nil {
					return nil, fail(err)
				}
				switch key {
				case "jc":
					in.Jc = v
				case "jmin":
					in.Jmin = v
				default:
					in.Jmax = v
				}
			case "s1", "s2", "s3", "s4":
				v, err := parseSmallInt(val, 65535)
				if err != nil {
					return nil, fail(err)
				}
				*[]*int{&in.S1, &in.S2, &in.S3, &in.S4}[key[1]-'1'] = v
			case "h1", "h2", "h3", "h4":
				if !validRange(val) {
					return nil, fail(errors.New("must be a number or a range like 100-200"))
				}
				*[]*string{&in.H1, &in.H2, &in.H3, &in.H4}[key[1]-'1'] = strings.ReplaceAll(val, " ", "")
			case "i1", "i2", "i3", "i4", "i5":
				if err := validSignaturePacket(val); err != nil {
					return nil, fail(err)
				}
				in.I[key[1]-'1'] = val
			case "headerprotectionkey":
				if val == "" {
					in.HeaderProtectionKey = nil
					continue
				}
				k, err := ParseKey(val)
				if err != nil {
					return nil, fail(err)
				}
				in.HeaderProtectionKey = &k
			case "contentpaddingaddition":
				if !validRange(val) {
					return nil, fail(errors.New("must be a number or a range"))
				}
				in.ContentPaddingAddition = val
			case "rekeyaftertime", "rekeytimeout", "rejectaftertime", "keepalivetimeout", "maxhandshakeattempts":
				if !validRange(val) {
					return nil, fail(errors.New("must be a number or a range"))
				}
				switch key {
				case "rekeyaftertime":
					in.RekeyAfterTime = val
				case "rekeytimeout":
					in.RekeyTimeout = val
				case "rejectaftertime":
					in.RejectAfterTime = val
				case "keepalivetimeout":
					in.KeepaliveTimeout = val
				default:
					in.MaxHandshakeAttempts = val
				}
			case "randomtrailers", "disablecookies":
				b, err := parseBool(val)
				if err != nil {
					return nil, fail(err)
				}
				if key == "randomtrailers" {
					in.RandomTrailers = &b
				} else {
					in.DisableCookies = &b
				}
			case "j1", "j2", "j3", "itime":
				warn("%s is an AmneziaWG 1.5 option that is no longer used and was ignored", strings.ToUpper(key[:1])+key[1:])
			case "preup", "postup", "predown", "postdown":
				warn("scripts (%s) are not supported for security reasons and were ignored", key)
			case "table", "fwmark", "saveconfig":
				warn("%s is not supported on Windows and was ignored", key)
			default:
				warn("unknown option %q in [Interface] was ignored", strings.TrimSpace(line[:eq]))
			}
		} else {
			switch key {
			case "publickey":
				k, err := ParseKey(val)
				if err != nil {
					return nil, fail(err)
				}
				peer.PublicKey = k
			case "presharedkey":
				k, err := ParseKey(val)
				if err != nil {
					return nil, fail(err)
				}
				if !k.IsZero() {
					peer.PresharedKey = &k
				}
			case "allowedips":
				for _, a := range splitList(val) {
					p, err := parsePrefix(a)
					if err != nil {
						return nil, fail(err)
					}
					peer.AllowedIPs = append(peer.AllowedIPs, p.Masked())
				}
			case "endpoint":
				e, err := ParseEndpoint(val)
				if err != nil {
					return nil, fail(err)
				}
				peer.Endpoint = e
			case "persistentkeepalive":
				if strings.EqualFold(val, "off") {
					val = "0"
				}
				if !validRange(val) {
					return nil, fail(errors.New("must be a number of seconds"))
				}
				peer.PersistentKeepalive = val
			default:
				warn("unknown option %q in [Peer] was ignored", strings.TrimSpace(line[:eq]))
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, &ParseError{lineNo, "line is too long"}
	}
	flushPeer()

	if !sawInterface {
		return nil, &ParseError{0, "missing [Interface] section"}
	}
	if !sawPrivateKey {
		return nil, &ParseError{0, "the [Interface] section has no PrivateKey"}
	}
	if len(cfg.Interface.Addresses) == 0 {
		return nil, &ParseError{0, "the [Interface] section has no Address"}
	}
	if len(cfg.Peers) == 0 {
		return nil, &ParseError{0, "the config has no [Peer] section"}
	}
	for i, p := range cfg.Peers {
		if p.PublicKey.IsZero() {
			return nil, &ParseError{0, fmt.Sprintf("peer %d has no PublicKey", i+1)}
		}
	}
	if err := cfg.validateObfuscation(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *WGConfig) validateObfuscation() error {
	in := &c.Interface
	if in.Jmin > in.Jmax && in.Jmax != 0 {
		return &ParseError{0, "Jmin must not be larger than Jmax"}
	}
	if in.Jc > 0 && in.Jmax == 0 {
		return &ParseError{0, "Jc is set but Jmax is missing"}
	}
	if in.HeaderProtectionKey != nil {
		for _, s := range []int{in.S1, in.S2, in.S3, in.S4} {
			if s < 12 {
				return &ParseError{0, "HeaderProtectionKey requires S1, S2, S3 and S4 to be at least 12"}
			}
		}
	}
	return nil
}

// HasEndpoint reports whether at least one peer has an endpoint.
func (c *WGConfig) HasEndpoint() bool {
	for _, p := range c.Peers {
		if !p.Endpoint.IsEmpty() {
			return true
		}
	}
	return false
}
