package ovpn

import (
	"path/filepath"
	"strings"
)

// bundledSSLEnv points OpenSSL at the folders shipped next to Green Ping Client's
// own openvpn.exe (dir): ssl\modules holds the legacy provider that old
// configs need (BF-CBC and friends). OpenVPN only reads these from its own
// registry key, which a Green Ping Client install does not have, and otherwise
// falls back to C:\Windows\System32\ssl. Existing values are replaced.
func bundledSSLEnv(env []string, dir string) []string {
	vars := map[string]string{
		"OPENSSL_CONF":    filepath.Join(dir, "ssl", "openssl.cnf"),
		"OPENSSL_ENGINES": filepath.Join(dir, "ssl", "engines"),
		"OPENSSL_MODULES": filepath.Join(dir, "ssl", "modules"),
	}
	out := make([]string, 0, len(env)+len(vars))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if _, ok := vars[strings.ToUpper(name)]; ok {
			continue
		}
		out = append(out, kv)
	}
	for _, name := range []string{"OPENSSL_CONF", "OPENSSL_ENGINES", "OPENSSL_MODULES"} {
		out = append(out, name+"="+vars[name])
	}
	return out
}
