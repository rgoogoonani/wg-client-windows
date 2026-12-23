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
	if !s.Texts()[sec.Text] {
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

// A profile asks for exactly what its config needs: a login, the password
// of an encrypted key, or both.
func TestStoreLogin(t *testing.T) {
	const base = "client\ndev tun\nremote 1.2.3.4 1194\n<ca>\nCA\n</ca>\n<cert>\nC\n</cert>\n"
	const plain = "<key>\n-----BEGIN PRIVATE KEY-----\nK\n-----END PRIVATE KEY-----\n</key>\n"
	const locked = "<key>\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nK\n-----END ENCRYPTED PRIVATE KEY-----\n</key>\n"
	s, err := Open(t.TempDir(), xorProtector{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, text      string
		user, pass, key string
		before, after   bool // NeedsCredentials before and after entering them
	}{
		{"plain key", plain, "", "", "", false, false},
		{"plain key with askpass", plain + "askpass\n", "", "", "", false, false},
		{"login", plain + "auth-user-pass\n", "u", "p", "", true, false},
		{"login without password", plain + "auth-user-pass\n", "u", "", "", true, true},
		{"locked key", locked, "", "", "k", true, false},
		{"both", locked + "auth-user-pass\n", "u", "p", "k", true, false},
		{"both, key password missing", locked + "auth-user-pass\n", "u", "p", "", true, true},
	} {
		parsed, err := config.Parse(base+c.text, nil)
		if err != nil {
			t.Fatal(c.name, err)
		}
		p, err := s.Add(c.name, parsed)
		if err != nil {
			t.Fatal(c.name, err)
		}
		if p.NeedsCredentials != c.before {
			t.Errorf("%s: needs login = %v after the import", c.name, p.NeedsCredentials)
		}
		if err := s.SetCredentials(p.ID, c.user, c.pass, c.key); err != nil {
			t.Fatal(c.name, err)
		}
		if p, _ = s.Get(p.ID); p.NeedsCredentials != c.after {
			t.Errorf("%s: needs login = %v after entering it", c.name, p.NeedsCredentials)
		}
		// Editing the config keeps what was entered.
		if p, err = s.UpdateConfig(p.ID, parsed, true); err != nil || p.NeedsCredentials != c.after {
			t.Errorf("%s: needs login = %v after an edit (%v)", c.name, p.NeedsCredentials, err)
		}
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
