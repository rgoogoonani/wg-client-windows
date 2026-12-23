package config

import (
	"cmp"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// OVPNRemote is one "remote" entry of an OpenVPN config.
type OVPNRemote struct {
	Host  string
	Port  uint16
	Proto string // "udp" or "tcp"
}

// OVPNConfig is a sanitized, self-contained OpenVPN client configuration.
type OVPNConfig struct {
	// Text is the sanitized config with every referenced file inlined.
	Text    string
	Remotes []OVPNRemote
	// NeedsCredentials is true when the server asks for a username and
	// password (auth-user-pass) and none were embedded in the config.
	NeedsCredentials bool
	// Username / Password come from an inline <auth-user-pass> block or a
	// referenced credentials file; they are removed from Text.
	Username, Password string
	// AsksLogin is true when the server wants a username and password,
	// whether they are known or not.
	AsksLogin bool
	// NeedsKeyPassword is true when the private key is encrypted.
	NeedsKeyPassword bool
	// KeyMayAsk is true for keys that do not show whether they are
	// encrypted (PKCS #12).
	KeyMayAsk bool
	Dev       string // "tun" or "tap"
	Warnings  []string
}

// FileLookup returns the content of a file referenced by a config (for example
// "ca ca.crt"), relative to the config's own location.
type FileLookup func(name string) ([]byte, bool)

// OpenVPN runs with full privileges inside the service while its config comes
// from the user, a seller or a subscription. Only options a client needs to
// reach a server are therefore kept: a new or unusual option can never run a
// program, load a library or read and write files.
var ovpnAllowed = optionSet(`
	client pull tls-client dev
	remote remote-random remote-random-hostname proto proto-force port rport lport
	local bind nobind float multihome connect-retry connect-retry-max connect-timeout
	server-poll-timeout resolv-retry allow-pull-fqdn allow-recursive-routing
	http-proxy http-proxy-option http-proxy-retry http-proxy-timeout socks-proxy socks-proxy-retry
	tun-mtu tun-mtu-extra tun-mtu-max link-mtu udp-mtu max-packet-size mssfix fragment mtu-disc mtu-test
	sndbuf rcvbuf socket-flags tcp-nodelay tcp-queue-limit txqueuelen fast-io shaper passtos
	persist-key persist-tun persist-local-ip persist-remote-ip
	ping ping-restart ping-exit ping-timer-rem keepalive inactive session-timeout explicit-exit-notify
	comp-lzo comp-noadapt compress allow-compression
	cipher data-ciphers data-ciphers-fallback ncp-ciphers auth providers
	tls-cipher tls-ciphersuites tls-groups tls-cert-profile tls-version-min tls-version-max
	tls-timeout tls-exit ecdh-curve reneg-sec reneg-bytes reneg-pkts hand-window tran-window
	single-session key-direction replay-window mute-replay-warnings
	use-prediction-resistance force-tls-key-material-export protocol-flags
	allow-deprecated-insecure-static-crypto
	auth-user-pass auth-user-pass-optional auth-nocache auth-retry askpass static-challenge
	ca cert key dh extra-certs pkcs12 secret tls-auth tls-crypt tls-crypt-v2 crl-verify
	http-proxy-user-pass
	remote-cert-tls remote-cert-ku remote-cert-eku ns-cert-type verify-x509-name verify-hash
	peer-fingerprint x509-username-field
	route route-ipv6 route-gateway route-ipv6-gateway route-metric route-delay route-method
	route-nopull route-noexec max-routes redirect-gateway redirect-private block-ipv6
	block-outside-dns dhcp-option dns register-dns dhcp-renew dhcp-release dhcp-pre-release
	ip-win32 tap-sleep pull-filter client-nat
	ifconfig ifconfig-ipv6 ifconfig-nowarn ifconfig-noexec topology tun-ipv6
	push-peer-info setenv setenv-safe ignore-unknown-option
	mute disable-dco disable-occ opt-verify compat-mode
`)

// Options that try to run programs, load code or use files: they are dropped
// like every other option that is not allowed, but the user is told why.
var ovpnDangerous = map[string]string{
	"up": "script", "down": "script", "route-up": "script", "route-pre-down": "script",
	"ipchange": "script", "tls-verify": "script", "auth-user-pass-verify": "script",
	"client-connect": "script", "client-disconnect": "script", "client-crresponse": "script",
	"learn-address": "script", "tls-crypt-v2-verify": "script", "dns-updown": "script",
	"script-security": "script", "iproute": "script", "plugin": "script", "engine": "script",
	"cryptoapicert": "unsupported", "pkcs11-providers": "unsupported", "pkcs11-id": "unsupported",
	"capath": "unsupported", "tls-remote": "unsupported",
}

// Inline blocks a client config may contain ("connection" and
// "auth-user-pass" are handled on their own).
var ovpnBlocks = optionSet(`
	ca cert key dh extra-certs pkcs12 secret tls-auth tls-crypt tls-crypt-v2 crl-verify
	http-proxy-user-pass peer-fingerprint verify-hash
`)

func optionSet(names string) map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields(names) {
		m[n] = true
	}
	return m
}

// Options whose first argument is a file name that we inline as a block.
var ovpnFileOptions = map[string]bool{
	"ca": true, "cert": true, "key": true, "tls-auth": true, "tls-crypt": true,
	"tls-crypt-v2": true, "pkcs12": true, "secret": true, "dh": true,
	"extra-certs": true, "crl-verify": true, "http-proxy-user-pass": true,
}

// splitOVPNArgs splits an OpenVPN config line into arguments, honouring
// single/double quotes and backslash escapes like OpenVPN does.
func splitOVPNArgs(line string) []string {
	var args []string
	var cur strings.Builder
	inArg, quote := false, byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else if c == '\\' && quote == '"' && i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
			} else {
				cur.WriteByte(c)
			}
		case c == '"' || c == '\'':
			quote, inArg = c, true
		case c == '\\' && i+1 < len(line):
			i++
			cur.WriteByte(line[i])
			inArg = true
		case isOVPNSpace(c):
			if inArg {
				args = append(args, cur.String())
				cur.Reset()
				inArg = false
			}
		case (c == '#' || c == ';') && !inArg:
			i = len(line)
		default:
			cur.WriteByte(c)
			inArg = true
		}
	}
	if inArg {
		args = append(args, cur.String())
	}
	return args
}

// isOVPNSpace matches what separates arguments for OpenVPN (C isspace).
func isOVPNSpace(c byte) bool {
	return c == ' ' || c >= '\t' && c <= '\r'
}

// ovpnName is the option a line sets.
func ovpnName(arg string) string { return strings.ToLower(strings.TrimLeft(arg, "-")) }

// ovpnClientEnv reports whether an environment value set by a config is one
// a client passes on to the server (others only serve scripts).
func ovpnClientEnv(name string) bool {
	switch name {
	case "FORWARD_COMPATIBLE", "CLIENT_CERT", "PUSH_PEER_INFO":
		return true
	}
	return strings.HasPrefix(name, "UV_") || strings.HasPrefix(name, "IV_")
}

func quoteOVPNArg(a string) string {
	if a != "" && !strings.ContainsAny(a, " \t\v\f\"'\\#;") {
		return a
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(a) + `"`
}

func normProto(p string) string {
	p = strings.ToLower(p)
	if strings.HasPrefix(p, "tcp") {
		return "tcp"
	}
	return "udp"
}

// ParseOVPN parses and sanitizes an OpenVPN client config. lookup may be nil;
// it is used to inline files referenced by the config (ca, cert, key, ...).
func ParseOVPN(text string, lookup FileLookup) (*OVPNConfig, error) {
	text = normalizeText(text)
	cfg := &OVPNConfig{Dev: "tun"}
	warned := map[string]bool{}
	warn := func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		if !warned[msg] {
			warned[msg] = true
			cfg.Warnings = append(cfg.Warnings, msg)
		}
	}

	var out, tail strings.Builder // tail: lines that belong after everything else
	lines := strings.Split(text, "\n")
	defaultPort, defaultProto := uint16(1194), "udp"
	type pendingRemote struct {
		host  string
		port  string
		proto string
	}
	var remotes []pendingRemote
	isClient, hasPull, hasTLSClient := false, false, false
	hasCA, hasCert, hasKey, hasPKCS12, hasSecret := false, false, false, false, false
	authUserPass, askpass := false, false
	inConnection := false
	connProto, connPort, connFirst := "", "", 0

	for i := 0; i < len(lines); i++ {
		raw := strings.TrimSpace(lines[i])
		if raw == "" || raw[0] == '#' || raw[0] == ';' {
			continue
		}
		// Inline blocks: <tag> ... </tag>
		if strings.HasPrefix(raw, "<") && strings.HasSuffix(raw, ">") && !strings.HasPrefix(raw, "</") {
			tag := strings.ToLower(strings.TrimSpace(raw[1 : len(raw)-1]))
			if tag == "connection" {
				if inConnection {
					return nil, errors.New("a <connection> block starts inside another one")
				}
				inConnection = true
				connProto, connPort, connFirst = "", "", len(remotes)
				out.WriteString("<connection>\n")
				continue
			}
			var body []string
			closed := false
			for i++; i < len(lines); i++ {
				l := strings.ToLower(strings.TrimLeftFunc(lines[i], unicode.IsSpace))
				// Like OpenVPN: a line that starts with the closing tag ends
				// the block, whatever follows on it.
				if strings.HasPrefix(l, "</"+tag+">") {
					closed = true
					break
				}
				// OpenVPN reads long lines in pieces, so a closing tag in the
				// middle of one could end the block there and turn the rest
				// into options.
				if strings.Contains(l, "</"+tag+">") || strings.Contains(l, "connection>") {
					return nil, fmt.Errorf("inline block <%s> contains a misplaced closing tag", tag)
				}
				body = append(body, strings.TrimRight(lines[i], " \t"))
			}
			if !closed {
				return nil, fmt.Errorf("inline block <%s> is not closed", tag)
			}
			if tag != "auth-user-pass" && !ovpnBlocks[tag] {
				if ovpnDangerous[tag] == "" {
					warn("the <%s> block is not supported and was removed", tag)
				}
				continue
			}
			switch tag {
			case "auth-user-pass":
				authUserPass = true
				var vals []string
				for _, b := range body {
					if b = strings.TrimSpace(b); b != "" {
						vals = append(vals, b)
					}
				}
				if len(vals) >= 1 {
					cfg.Username = vals[0]
				}
				if len(vals) >= 2 {
					cfg.Password = vals[1]
				}
				continue
			case "ca":
				hasCA = true
			case "cert":
				hasCert = true
			case "key":
				hasKey = true
			case "pkcs12":
				hasPKCS12 = true
			case "secret":
				hasSecret = true
			}
			if strings.Contains(strings.Join(body, "\n"), "ENCRYPTED") && (tag == "key" || tag == "pkcs12") {
				cfg.NeedsKeyPassword = true
			}
			dst := &out
			if tag == "http-proxy-user-pass" {
				dst = &tail // not allowed inside <connection>
			}
			fmt.Fprintf(dst, "<%s>\n%s\n</%s>\n", tag, strings.Join(body, "\n"), tag)
			continue
		}
		if strings.HasPrefix(strings.ToLower(raw), "</connection>") {
			if !inConnection {
				continue
			}
			inConnection = false
			// "port" and "proto" apply to the whole block, wherever they are.
			for i := connFirst; i < len(remotes); i++ {
				remotes[i].port = cmp.Or(remotes[i].port, connPort)
				remotes[i].proto = cmp.Or(remotes[i].proto, connProto)
			}
			out.WriteString("</connection>\n")
			continue
		}

		args := splitOVPNArgs(raw)
		if len(args) == 0 {
			continue
		}
		// "setenv opt X" is OpenVPN's way to write option X so that versions
		// without it do not complain.
		for len(args) > 2 && ovpnName(args[0]) == "setenv" && args[1] == "opt" {
			args = args[2:]
		}
		opt := ovpnName(args[0])
		args[0] = opt

		if !ovpnAllowed[opt] {
			switch ovpnDangerous[opt] {
			case "script":
				warn("the %q option was removed because running scripts or plugins is not allowed", opt)
			case "unsupported":
				warn("the %q option is not supported and was removed", opt)
			}
			continue
		}

		switch opt {
		case "setenv", "setenv-safe":
			// Only values that are sent to the server matter to a client.
			if len(args) < 2 || !ovpnClientEnv(args[1]) {
				continue
			}
		case "providers":
			// A provider name can be the path of a library.
			args = slices.DeleteFunc(args, func(a string) bool {
				return a != "providers" && a != "legacy" && a != "default"
			})
			if len(args) < 2 {
				continue
			}
		case "socks-proxy":
			// The third argument is a file whose content OpenVPN would send
			// to the proxy.
			if len(args) > 3 {
				args = args[:3]
				warn("the password file of %q was removed", opt)
			}
		case "verify-hash", "peer-fingerprint":
			if len(args) < 2 {
				continue
			}
		case "client":
			isClient = true
		case "pull":
			hasPull = true
		case "tls-client":
			hasTLSClient = true
		case "dev":
			if len(args) > 1 {
				if strings.HasPrefix(strings.ToLower(args[1]), "tap") {
					cfg.Dev = "tap"
					args[1] = "tap"
				} else {
					cfg.Dev = "tun"
					args[1] = "tun"
				}
			}
		case "proto":
			if len(args) > 1 {
				if inConnection {
					connProto = normProto(args[1])
				} else {
					defaultProto = normProto(args[1])
				}
			}
		case "port", "rport":
			if len(args) > 1 {
				if p, err := strconv.ParseUint(args[1], 10, 16); err == nil {
					if inConnection {
						connPort = args[1]
					} else {
						defaultPort = uint16(p)
					}
				}
			}
		case "remote":
			if len(args) < 2 {
				return nil, errors.New("remote option without a server address")
			}
			r := pendingRemote{host: args[1]}
			if len(args) > 2 {
				r.port = args[2]
			}
			if len(args) > 3 {
				r.proto = normProto(args[3])
			}
			remotes = append(remotes, r)
		case "auth-user-pass":
			authUserPass = true
			if len(args) > 1 && args[1] != "username-only" && args[1] != "[inline]" {
				if lookup == nil {
					return nil, fmt.Errorf("credentials file %q is referenced but not available", args[1])
				}
				data, ok := lookup(args[1])
				if !ok {
					return nil, fmt.Errorf("credentials file %q was not found next to the config", args[1])
				}
				vals := strings.Split(normalizeText(string(data)), "\n")
				if len(vals) > 0 {
					cfg.Username = strings.TrimSpace(vals[0])
				}
				if len(vals) > 1 {
					cfg.Password = strings.TrimSpace(vals[1])
				}
			}
			continue // re-added below without a file argument
		case "askpass":
			askpass = true
			args = args[:1]
		case "http-proxy":
			// http-proxy host port [authfile|auto|auto-nct] [method]
			if len(args) > 3 {
				a := strings.ToLower(args[3])
				if a != "auto" && a != "auto-nct" && a != "stdin" {
					if lookup == nil {
						return nil, fmt.Errorf("proxy credentials file %q is not available", args[3])
					}
					data, ok := lookup(args[3])
					if !ok {
						return nil, fmt.Errorf("proxy credentials file %q was not found", args[3])
					}
					body := strings.TrimSpace(normalizeText(string(data)))
					if strings.Contains(body, "</") {
						return nil, fmt.Errorf("proxy credentials file %q is not valid", args[3])
					}
					fmt.Fprintf(&tail, "<http-proxy-user-pass>\n%s\n</http-proxy-user-pass>\n", body)
					args[3] = "file-inline"
				}
			}
		}

		if ovpnFileOptions[opt] {
			if len(args) < 2 {
				return nil, fmt.Errorf("option %q needs a file", opt)
			}
			if args[1] == "[inline]" || args[1] == "file-inline" {
				// Old style: the content comes from an inline block elsewhere
				// in the file, which is all OpenVPN needs today.
				if (opt == "tls-auth" || opt == "secret") && len(args) > 2 {
					writeOVPNLine(&out, []string{"key-direction", args[2]})
				}
				continue
			}
			if lookup == nil {
				return nil, fmt.Errorf("file %q (%s) is referenced but not available; put it next to the config or inside the same zip", args[1], opt)
			}
			data, ok := lookup(args[1])
			if !ok {
				return nil, fmt.Errorf("file %q (%s) was not found next to the config", args[1], opt)
			}
			body := strings.TrimSpace(normalizeText(string(data)))
			if opt == "pkcs12" {
				return nil, errors.New("binary pkcs12 files are not supported; please convert the certificate to PEM (ca/cert/key)")
			}
			switch opt {
			case "ca":
				hasCA = true
			case "cert":
				hasCert = true
			case "key":
				hasKey = true
				if strings.Contains(body, "ENCRYPTED") {
					cfg.NeedsKeyPassword = true
				}
			case "secret":
				hasSecret = true
			}
			// The file ends up in the config: it must not close its own block.
			if low := strings.ToLower(body); strings.Contains(low, "</"+opt+">") || strings.Contains(low, "connection>") {
				return nil, fmt.Errorf("file %q (%s) is not valid", args[1], opt)
			}
			fmt.Fprintf(&out, "<%s>\n%s\n</%s>\n", opt, body, opt)
			if (opt == "tls-auth" || opt == "secret") && len(args) > 2 {
				// "tls-auth file 1" -> inline block plus key-direction.
				writeOVPNLine(&out, []string{"key-direction", args[2]})
			}
			continue
		}
		if n := writeOVPNLine(&out, args); n > ovpnMaxLine {
			return nil, fmt.Errorf("the %q line is too long", opt)
		}
	}

	if inConnection {
		return nil, errors.New("inline block <connection> is not closed")
	}
	if !isClient && !(hasTLSClient && hasPull) && !hasSecret {
		return nil, errors.New("this OpenVPN file is not a client config (missing \"client\")")
	}
	if len(remotes) == 0 {
		return nil, errors.New("the OpenVPN config has no \"remote\" server")
	}
	if !hasCA && !hasPKCS12 && !hasSecret {
		return nil, errors.New("the OpenVPN config has no CA certificate")
	}
	if !authUserPass && !hasPKCS12 && !hasSecret && (!hasCert || !hasKey) {
		return nil, errors.New("the OpenVPN config has neither a client certificate/key nor username/password login")
	}

	for _, r := range remotes {
		rem := OVPNRemote{Host: r.host, Port: defaultPort, Proto: defaultProto}
		if r.port != "" {
			p, err := strconv.ParseUint(r.port, 10, 16)
			if err != nil || p == 0 {
				return nil, fmt.Errorf("invalid port %q for remote %s", r.port, r.host)
			}
			rem.Port = uint16(p)
		}
		if r.proto != "" {
			rem.Proto = r.proto
		}
		cfg.Remotes = append(cfg.Remotes, rem)
	}
	if authUserPass {
		out.WriteString("auth-user-pass\n")
		cfg.AsksLogin = true
		cfg.NeedsCredentials = cfg.Username == "" || cfg.Password == ""
	}
	cfg.KeyMayAsk = hasPKCS12
	if askpass && hasPKCS12 {
		cfg.NeedsKeyPassword = true
	}
	cfg.Text = out.String() + tail.String()
	return cfg, nil
}

// ovpnMaxLine is the longest option line OpenVPN reads in one piece.
const ovpnMaxLine = 254

// writeOVPNLine writes one option and returns the length of its line.
func writeOVPNLine(b *strings.Builder, args []string) int {
	start := b.Len()
	for i, a := range args {
		if i > 0 {
			b.WriteByte(' ')
			b.WriteString(quoteOVPNArg(a))
		} else {
			b.WriteString(a)
		}
	}
	b.WriteByte('\n')
	return b.Len() - start
}

// FileLookupFromMap builds a FileLookup over a set of files keyed by their
// path (forward slashes). References are resolved relative to baseDir first,
// then by bare file name anywhere in the set.
func FileLookupFromMap(files map[string][]byte, baseDir string) FileLookup {
	return func(name string) ([]byte, bool) {
		name = strings.ReplaceAll(strings.TrimSpace(name), `\`, "/")
		cands := []string{path.Clean(path.Join(baseDir, name)), path.Clean(name)}
		for _, c := range cands {
			if d, ok := files[c]; ok {
				return d, true
			}
		}
		base := strings.ToLower(path.Base(name))
		for k, d := range files {
			if strings.ToLower(path.Base(k)) == base {
				return d, true
			}
		}
		return nil, false
	}
}

// OVPNOptions returns the options of a sanitized config, one per line,
// without its inline blocks.
func OVPNOptions(text string) [][]string {
	var out [][]string
	FilterOVPN(text, func(args []string) bool {
		out = append(out, args)
		return true
	})
	return out
}

// FilterOVPN returns a sanitized config without the options keep refuses.
// Inline blocks such as <ca> stay as they are; the options within
// <connection> blocks are filtered too.
func FilterOVPN(text string, keep func(args []string) bool) string {
	var b strings.Builder
	inline := ""
	for _, line := range strings.SplitAfter(text, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case inline != "":
			if strings.HasPrefix(strings.ToLower(t), "</"+inline+">") {
				inline = ""
			}
		case strings.HasPrefix(t, "<"):
			if name := strings.ToLower(strings.Trim(t, "</>")); name != "connection" && !strings.HasPrefix(t, "</") {
				inline = name
			}
		default:
			if args := splitOVPNArgs(t); len(args) > 0 {
				args[0] = ovpnName(args[0])
				if !keep(args) {
					continue
				}
			}
		}
		b.WriteString(line)
	}
	return b.String()
}
