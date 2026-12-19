package ovpn

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestBundledSSLEnv(t *testing.T) {
	dir := filepath.Join("C:", "Program Files", "Green Ping Client", "openvpn")
	got := bundledSSLEnv([]string{"PATH=x", "openssl_modules=evil", "OPENSSL_CONF=evil", "A=b"}, dir)
	want := []string{
		"PATH=x",
		"A=b",
		"OPENSSL_CONF=" + filepath.Join(dir, "ssl", "openssl.cnf"),
		"OPENSSL_ENGINES=" + filepath.Join(dir, "ssl", "engines"),
		"OPENSSL_MODULES=" + filepath.Join(dir, "ssl", "modules"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}
