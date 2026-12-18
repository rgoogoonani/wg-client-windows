package config

import (
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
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
	// NeedsKeyPassword is true when the private key is encrypted (askpass).
	NeedsKeyPassword bool
	Dev              string // "tun" or "tap"
	Warnings         []string
}

// FileLookup returns the content of a file referenced by a config (for example
// "ca ca.crt"), relative to the config's own location.
type FileLookup func(name string) ([]byte, bool)

// Options that can run programs, load code or write files. OpenVPN runs with
// full privileges inside the service, so a config must never be able to use
// these. They are removed and a warning is recorded.
var ovpnForbidden = map[string]string{
	"up": "script", "down": "script", "route-up": "script", "route-pre-down": "script",
	"ipchange": "script", "tls-verify": "script", "auth-user-pass-verify": "script",
	"client-connect": "script", "client-disconnect": "script", "learn-address": "script",
	"dns-updown": "script", "script-security": "script", "plugin": "plugin",
	"engine": "plugin", "providers": "plugin", "provider-path": "plugin",
	"pkcs11-providers": "plugin", "pkcs11-id": "plugin", "pkcs11-id-management": "plugin",
	"pkcs11-protected-authentication": "plugin", "pkcs11-cert-private": "plugin",
	"pkcs11-private-mode": "plugin", "pkcs11-pin-cache": "plugin",
	"config": "file", "cd": "file", "chroot": "file", "log": "file", "log-append": "file",
	"status": "file", "writepid": "file", "replay-persist": "file", "tmp-dir": "file",
	"tls-export-cert": "file", "ifconfig-pool-persist": "file", "capath": "file",
	"win-sys": "file", "iproute": "file", "daemon": "control", "service": "control",
	"management": "control", "management-client": "control", "management-hold": "control",
	"management-query-passwords": "control", "management-query-proxy": "control",
	"management-query-remote": "control", "management-forget-disconnect": "control",
	"management-signal": "control", "management-log-cache": "control",
	"management-up-down": "control", "management-client-auth": "control",
	"management-client-user": "control", "management-client-group": "control",
	"management-external-key": "control", "management-external-cert": "control",
	"dev-node": "control", "windows-driver": "control", "user": "control", "group": "control",
	"verb": "control", "syslog": "control", "machine-readable-output": "control",
	"cryptoapicert": "unsupported", "show-net-up": "control", "suppress-timestamps": "control",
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
		case c == ' ' || c == '\t':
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

func quoteOVPNArg(a string) string {
	if a != "" && !strings.ContainsAny(a, " \t\"'\\#;") {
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

	var out strings.Builder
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
	authUserPass := false
	inConnection := false
	connProto, connPort := "", ""

	for i := 0; i < len(lines); i++ {
		raw := strings.TrimSpace(lines[i])
		if raw == "" || raw[0] == '#' || raw[0] == ';' {
			continue
		}
		// Inline blocks: <tag> ... </tag>
		if strings.HasPrefix(raw, "<") && strings.HasSuffix(raw, ">") && !strings.HasPrefix(raw, "</") {
			tag := strings.ToLower(strings.TrimSpace(raw[1 : len(raw)-1]))
			if tag == "connection" {
				inConnection = true
				connProto, connPort = "", ""
				out.WriteString("<connection>\n")
				continue
			}
			var body []string
			closed := false
			for i++; i < len(lines); i++ {
				l := strings.TrimSpace(lines[i])
				if strings.EqualFold(l, "</"+tag+">") {
					closed = true
					break
				}
				body = append(body, strings.TrimRight(lines[i], " \t"))
			}
			if !closed {
				return nil, fmt.Errorf("inline block <%s> is not closed", tag)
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
			fmt.Fprintf(&out, "<%s>\n%s\n</%s>\n", tag, strings.Join(body, "\n"), tag)
			continue
		}
		if strings.EqualFold(raw, "</connection>") {
			inConnection = false
			out.WriteString("</connection>\n")
			continue
		}

		args := splitOVPNArgs(raw)
		if len(args) == 0 {
			continue
		}
		opt := strings.ToLower(strings.TrimPrefix(args[0], "--"))
		args[0] = opt

		if kind, bad := ovpnForbidden[opt]; bad {
			switch kind {
			case "script", "plugin":
				warn("the %q option was removed because running scripts or plugins is not allowed", opt)
			case "unsupported":
				warn("the %q option is not supported and was removed", opt)
			}
			continue
		}

		switch opt {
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
		case "dev-type":
			continue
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
			} else if inConnection {
				r.port = connPort
			}
			if len(args) > 3 {
				r.proto = normProto(args[3])
			} else if inConnection {
				r.proto = connProto
			}
			remotes = append(remotes, r)
		case "auth-user-pass":
			authUserPass = true
			if len(args) > 1 {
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
			cfg.NeedsKeyPassword = true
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
					fmt.Fprintf(&out, "<http-proxy-user-pass>\n%s\n</http-proxy-user-pass>\n", strings.TrimSpace(normalizeText(string(data))))
					args[3] = "file-inline"
				}
			}
		}

		if ovpnFileOptions[opt] {
			if len(args) < 2 {
				return nil, fmt.Errorf("option %q needs a file", opt)
			}
			if args[1] == "[inline]" || args[1] == "file-inline" {
				// Content comes from an inline block elsewhere in the file.
				writeOVPNLine(&out, args)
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
			fmt.Fprintf(&out, "<%s>\n%s\n</%s>\n", opt, body, opt)
			// Options with extra arguments after the file name (tls-auth key
			// direction, crl-verify dir, secret direction) keep them.
			if len(args) > 2 {
				extra := append([]string{opt, "[inline]"}, args[2:]...)
				if opt == "tls-auth" || opt == "secret" {
					// "tls-auth file 1" -> inline block plus key-direction.
					fmt.Fprintf(&out, "key-direction %s\n", args[2])
					continue
				}
				writeOVPNLine(&out, extra)
			}
			continue
		}
		writeOVPNLine(&out, args)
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
		cfg.NeedsCredentials = cfg.Username == "" || cfg.Password == ""
	}
	cfg.Text = out.String()
	return cfg, nil
}

func writeOVPNLine(b *strings.Builder, args []string) {
	for i, a := range args {
		if i > 0 {
			b.WriteByte(' ')
			b.WriteString(quoteOVPNArg(a))
		} else {
			b.WriteString(a)
		}
	}
	b.WriteByte('\n')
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
