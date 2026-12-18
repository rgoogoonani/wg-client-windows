package config

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Protocol identifies the VPN protocol of a profile.
type Protocol string

const (
	ProtoAmneziaWG Protocol = "amneziawg"
	ProtoWireGuard Protocol = "wireguard"
	ProtoOpenVPN   Protocol = "openvpn"
)

// ErrNotAConfig is returned when the input does not look like any supported
// VPN configuration format.
var ErrNotAConfig = errors.New("not a WireGuard, AmneziaWG or OpenVPN configuration")

// Parsed is the result of parsing any supported configuration input.
type Parsed struct {
	Protocol Protocol
	// Name is a suggested display name (from an Amnezia key description);
	// empty when the input carries no name.
	Name string
	// Text is the canonical config text that should be stored.
	Text     string
	WG       *WGConfig
	OVPN     *OVPNConfig
	Warnings []string
}

// Server returns a short "host:port" description of the server.
func (p *Parsed) Server() string {
	switch {
	case p.WG != nil:
		for _, peer := range p.WG.Peers {
			if !peer.Endpoint.IsEmpty() {
				return peer.Endpoint.String()
			}
		}
	case p.OVPN != nil && len(p.OVPN.Remotes) > 0:
		r := p.OVPN.Remotes[0]
		return fmt.Sprintf("%s:%d/%s", r.Host, r.Port, r.Proto)
	}
	return ""
}

var reInterface = regexp.MustCompile(`(?im)^\s*\[interface\]\s*$`)
var reOVPNRemote = regexp.MustCompile(`(?im)^\s*(--)?remote\s+\S+`)

// MaxConfigSize is the largest config input accepted.
const MaxConfigSize = 1 << 20

// Parse detects the format of text and parses it. nameHint is used for error
// messages only. lookup resolves files referenced by OpenVPN configs.
func Parse(text string, lookup FileLookup) (*Parsed, error) {
	if len(text) > MaxConfigSize {
		return nil, errors.New("config is too large")
	}
	text = normalizeText(text)
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return nil, ErrNotAConfig
	}
	switch {
	case reInterface.MatchString(text):
		wg, err := ParseWG(text)
		if err != nil {
			return nil, err
		}
		return &Parsed{Protocol: wg.Protocol(), Text: wg.String(), WG: wg, Warnings: wg.Warnings}, nil
	case strings.HasPrefix(strings.ToLower(trimmed), "vpn://"):
		return ParseAmneziaKey(trimmed, lookup)
	case reOVPNRemote.MatchString(text):
		ov, err := ParseOVPN(text, lookup)
		if err != nil {
			return nil, err
		}
		return &Parsed{Protocol: ProtoOpenVPN, Text: ov.Text, OVPN: ov, Warnings: ov.Warnings}, nil
	}
	// A bare Amnezia key without the vpn:// prefix.
	if !strings.ContainsAny(trimmed, " \n\t") && len(trimmed) > 40 {
		if p, err := ParseAmneziaKey(trimmed, lookup); err == nil {
			return p, nil
		}
	}
	return nil, ErrNotAConfig
}

// FindAmneziaKeys extracts every vpn:// key from free text (for example a
// message pasted from a chat app).
func FindAmneziaKeys(text string) []string {
	re := regexp.MustCompile(`vpn://[A-Za-z0-9_\-+/=]+`)
	return re.FindAllString(text, -1)
}

// qUncompress implements Qt's qUncompress: a 4 byte big-endian length
// followed by a zlib stream.
func qUncompress(b []byte) ([]byte, error) {
	if len(b) < 5 {
		return nil, errors.New("data too short")
	}
	size := binary.BigEndian.Uint32(b[:4])
	if size > MaxConfigSize*4 {
		return nil, errors.New("data too large")
	}
	r, err := zlib.NewReader(bytes.NewReader(b[4:]))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(io.LimitReader(r, MaxConfigSize*4))
}

func decodeBase64Loose(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64")
}

type amneziaContainer map[string]json.RawMessage

type amneziaJSON struct {
	Containers       []amneziaContainer `json:"containers"`
	DefaultContainer string             `json:"defaultContainer"`
	Description      string             `json:"description"`
	Name             string             `json:"name"`
	HostName         string             `json:"hostName"`
	DNS1             string             `json:"dns1"`
	DNS2             string             `json:"dns2"`
	APIConfig        json.RawMessage    `json:"api_config"`
	AuthData         json.RawMessage    `json:"auth_data"`
	APIKey           json.RawMessage    `json:"api_key"`
}

// ParseAmneziaKey decodes an Amnezia "vpn://" share key. Keys that contain
// several containers yield the default container (or the first supported).
func ParseAmneziaKey(key string, lookup FileLookup) (*Parsed, error) {
	s := strings.TrimSpace(key)
	if len(s) >= 6 && strings.EqualFold(s[:6], "vpn://") {
		s = s[6:]
	}
	raw, err := decodeBase64Loose(s)
	if err != nil {
		return nil, errors.New("invalid vpn:// key")
	}
	data := raw
	if u, err := qUncompress(raw); err == nil {
		data = u
	}
	// Some keys directly wrap a plain config instead of Amnezia JSON.
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		txt := string(data)
		if reInterface.MatchString(txt) || reOVPNRemote.MatchString(txt) {
			return Parse(txt, lookup)
		}
		return nil, errors.New("invalid vpn:// key")
	}
	var aj amneziaJSON
	if err := json.Unmarshal(data, &aj); err != nil {
		return nil, errors.New("invalid vpn:// key: unreadable content")
	}
	if len(aj.Containers) == 0 {
		if len(aj.APIConfig) > 0 || len(aj.AuthData) > 0 || len(aj.APIKey) > 0 {
			return nil, errors.New("this is an Amnezia Premium/Free subscription key; it only works in the official Amnezia app")
		}
		return nil, errors.New("the vpn:// key contains no VPN configuration")
	}
	name := strings.TrimSpace(aj.Description)
	if name == "" {
		name = strings.TrimSpace(aj.Name)
	}
	if name == "" {
		name = aj.HostName
	}
	ordered := make([]amneziaContainer, 0, len(aj.Containers))
	for _, c := range aj.Containers {
		var cname string
		_ = json.Unmarshal(c["container"], &cname)
		if cname == aj.DefaultContainer {
			ordered = append([]amneziaContainer{c}, ordered...)
		} else {
			ordered = append(ordered, c)
		}
	}
	var lastErr error = errors.New("the vpn:// key has no AmneziaWG, WireGuard or OpenVPN configuration (other protocols like XRay/Cloak are not supported)")
	for _, c := range ordered {
		for field, rawProto := range c {
			if field == "container" {
				continue
			}
			var proto struct {
				LastConfig string `json:"last_config"`
			}
			if json.Unmarshal(rawProto, &proto) != nil || proto.LastConfig == "" {
				continue
			}
			var last struct {
				Config string `json:"config"`
			}
			if json.Unmarshal([]byte(proto.LastConfig), &last) != nil || last.Config == "" {
				continue
			}
			text := last.Config
			dns1, dns2 := aj.DNS1, aj.DNS2
			if dns1 == "" {
				dns1 = "1.1.1.1"
			}
			if dns2 == "" {
				dns2 = "1.0.0.1"
			}
			text = strings.ReplaceAll(text, "$PRIMARY_DNS", dns1)
			text = strings.ReplaceAll(text, "$SECONDARY_DNS", dns2)
			p, err := Parse(text, lookup)
			if err != nil {
				lastErr = err
				continue
			}
			p.Name = name
			return p, nil
		}
	}
	return nil, lastErr
}
