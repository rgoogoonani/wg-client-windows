package store

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
)

func k() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.StdEncoding.EncodeToString(b[:])
}

func parsedWG(t *testing.T) *config.Parsed {
	t.Helper()
	p, err := config.Parse("[Interface]\nPrivateKey = "+k()+"\nAddress = 10.0.0.2/32\nJc = 2\nJmin = 1\nJmax = 9\n[Peer]\nPublicKey = "+k()+"\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n", nil)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// xorProtector is a fake protector that proves data is transformed at rest.
type xorProtector struct{}

func (xorProtector) Protect(b []byte) ([]byte, error) {
	o := make([]byte, len(b))
	for i := range b {
		o[i] = b[i] ^ 0x5a
	}
	return o, nil
}
func (x xorProtector) Unprotect(b []byte) ([]byte, error) { return x.Protect(b) }

func TestStoreLifecycle(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, xorProtector{})
	if err != nil {
		t.Fatal(err)
	}
	p1, err := s.Add("Germany", parsedWG(t))
	if err != nil {
		t.Fatal(err)
	}
	p2, _ := s.Add("germany", parsedWG(t))
	if p2.Name != "germany (2)" {
		t.Fatalf("unique name = %q", p2.Name)
	}
	if p1.Protocol != config.ProtoAmneziaWG || !p1.FullTunnel || p1.Server != "1.2.3.4:51820" {
		t.Fatalf("meta = %+v", p1)
	}
	// Secret is encrypted on disk.
	raw, _ := os.ReadFile(filepath.Join(dir, "profiles", p1.ID+".cfg"))
	if bytes.Contains(raw, []byte("PrivateKey")) {
		t.Fatal("secret stored in plain text")
	}
	sec, err := s.Secret(p1.ID)
	if err != nil || sec.Text == "" {
		t.Fatalf("secret: %v", err)
	}
	if id, dup := s.FindDuplicate(&config.Parsed{Protocol: config.ProtoAmneziaWG, Text: sec.Text}); !dup || id != p1.ID {
		t.Fatal("duplicate not detected")
	}
	// Rename to an existing name gets a suffix.
	up, err := s.Update(p2.ID, func(p *Profile) error { p.Name = "Germany"; p.Favorite = true; return nil })
	if err != nil || up.Name != "Germany (2)" {
		t.Fatalf("rename: %v %q", err, up.Name)
	}
	if l := s.List(); l[0].ID != p2.ID {
		t.Fatal("favorites must be listed first")
	}
	// Reopen from disk.
	s2, err := Open(dir, xorProtector{})
	if err != nil {
		t.Fatal(err)
	}
	if len(s2.List()) != 2 {
		t.Fatalf("reloaded %d profiles", len(s2.List()))
	}
	if err := s2.Delete(p1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Get(p1.ID); err != ErrNotFound {
		t.Fatal("deleted profile still present")
	}
	if _, err := os.Stat(filepath.Join(dir, "profiles", p1.ID+".cfg")); !os.IsNotExist(err) {
		t.Fatal("secret file not deleted")
	}
	if err := s2.Reorder([]string{"unknown", p2.ID}); err != nil {
		t.Fatal(err)
	}
}

func TestStoreCorruptIndex(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "profiles.json"), []byte("{not json"), 0o600)
	s, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.List()) != 0 {
		t.Fatal("expected empty store")
	}
	if _, err := os.Stat(filepath.Join(dir, "profiles.json.corrupt")); err != nil {
		t.Fatal("corrupt file not preserved")
	}
}

func TestSettings(t *testing.T) {
	dir := t.TempDir()
	ss, err := OpenSettings(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ss.Get().Language != "fa" || !ss.Get().AutoReconnect {
		t.Fatal("bad defaults")
	}
	_, err = ss.Update(func(s *Settings) {
		s.Language = "xx"
		s.Split.Mode = "include"
		s.Split.Apps = []AppRule{{Kind: "exe", Value: `C:\Discord.exe`}, {Kind: "exe", Value: `c:\discord.exe`}, {Kind: "bogus", Value: "x"}, {Kind: "name", Value: " "}}
	})
	if err != nil {
		t.Fatal(err)
	}
	ss2, _ := OpenSettings(dir)
	got := ss2.Get()
	if got.Language != "fa" || got.Split.Mode != SplitInclude || len(got.Split.Apps) != 1 {
		t.Fatalf("normalized settings = %+v", got)
	}
}
