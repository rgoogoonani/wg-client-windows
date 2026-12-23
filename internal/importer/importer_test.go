package importer

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func key() string {
	var k [32]byte
	rand.Read(k[:])
	return base64.StdEncoding.EncodeToString(k[:])
}

func awg(endpoint string) string {
	return "[Interface]\nPrivateKey = " + key() + "\nAddress = 10.8.0.2/32\nJc = 3\nJmin = 10\nJmax = 50\nH1 = 1\n\n[Peer]\nPublicKey = " + key() + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = " + endpoint + "\n"
}

const ca = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"

func makeZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, content := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		f.Write([]byte(content))
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func names(r Result) []string {
	var n []string
	for _, it := range r.Items {
		n = append(n, it.Name)
	}
	return n
}

func TestImportZipMixed(t *testing.T) {
	inner := makeZip(t, map[string]string{"inner/nl.conf": awg("5.6.7.8:443")})
	z := makeZip(t, map[string]string{
		"Germany/wg0.conf":    awg("1.2.3.4:51820"),
		"France/wg0.conf":     awg("2.3.4.5:51820"),
		"سرور ایران.conf":     awg("3.4.5.6:51820"),
		"office/office.ovpn":  "client\ndev tun\nremote 9.9.9.9 1194\nca ca.crt\nauth-user-pass\n",
		"office/ca.crt":       ca,
		"readme.md":           "# just docs",
		"broken.conf":         "[Interface]\nPrivateKey = nope\n",
		"__MACOSX/._wg0.conf": "junk",
		".hidden/x.conf":      awg("1.1.1.1:1"),
		"nested.zip":          string(inner),
		"keys.txt":            "no keys here",
		"photo.jpg":           "\xff\xd8\xff\xe0binary",
	})
	r := Import([]File{{Path: "my configs.zip", Data: z}})
	got := strings.Join(names(r), "|")
	for _, want := range []string{"Germany - wg0", "France - wg0", "سرور ایران", "office", "nl"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing item %q in %q", want, got)
		}
	}
	if len(r.Items) != 5 {
		t.Errorf("expected 5 items, got %d: %q", len(r.Items), got)
	}
	reasons := map[string]string{}
	for _, s := range r.Skipped {
		reasons[s.Source] = s.Reason
	}
	if _, ok := reasons["my configs/broken.conf"]; !ok {
		t.Errorf("broken.conf should be reported, skipped = %+v", r.Skipped)
	}
	if _, ok := reasons["my configs/keys.txt"]; !ok {
		t.Errorf("keys.txt should be reported as not a config, skipped = %+v", r.Skipped)
	}
	for src := range reasons {
		if strings.Contains(src, "readme") || strings.Contains(src, "photo") || strings.Contains(src, "ca.crt") || strings.Contains(src, "MACOSX") {
			t.Errorf("%s should be ignored silently", src)
		}
	}
	for _, it := range r.Items {
		if it.Name == "office" && !strings.Contains(it.Parsed.Text, "<ca>") {
			t.Error("ovpn referenced file was not inlined")
		}
	}
}

func TestImportTextWithManyKeys(t *testing.T) {
	// Plain configs are imported from text as well.
	r := Text("\n\n" + awg("4.4.4.4:51820"))
	if len(r.Items) != 1 || r.Items[0].Name != "4.4.4.4" {
		t.Fatalf("got %+v", r)
	}
	r = Text("random words")
	if len(r.Items) != 0 || len(r.Skipped) != 1 {
		t.Fatalf("expected a skipped entry, got %+v", r)
	}
}

func TestZipLimits(t *testing.T) {
	big := strings.Repeat("A", MaxFileSize+10)
	z := makeZip(t, map[string]string{"huge.conf": big, "ok.conf": awg("1.2.3.4:1")})
	r := Import([]File{{Path: "a.zip", Data: z}})
	if len(r.Items) != 1 {
		t.Fatalf("items = %d", len(r.Items))
	}
	found := false
	for _, s := range r.Skipped {
		if strings.Contains(s.Source, "huge.conf") && strings.Contains(s.Reason, "large") {
			found = true
		}
	}
	if !found {
		t.Fatalf("huge file not reported: %+v", r.Skipped)
	}
	// Not a zip despite the extension.
	r = Import([]File{{Path: "fake.zip", Data: []byte("hello")}})
	if len(r.Skipped) != 1 || len(r.Items) != 0 {
		t.Fatalf("fake zip: %+v", r)
	}
}

func TestSanitizeName(t *testing.T) {
	cases := map[string]string{
		"  my_server\t01 ":       "my server 01",
		"":                       "VPN",
		"a\x00b":                 "ab",
		strings.Repeat("x", 100): strings.Repeat("x", 64),
	}
	for in, want := range cases {
		if got := SanitizeName(in); got != want {
			t.Errorf("SanitizeName(%q) = %q, want %q", in, got, want)
		}
	}
}

// Subscription links often return all configs one below the other.
func TestImportSeveralConfigsInOneText(t *testing.T) {
	text := "# Name = Germany 1\r\n" + awg("4.4.4.4:51820") + "\r\n\r\n# فرانسه\r\n" + awg("5.5.5.5:51820") + "\n" + awg("6.6.6.6:51820") + "\n[Interface]\nPrivateKey = broken\n"
	r := Text(text)
	var got []string
	for _, it := range r.Items {
		got = append(got, it.Name+" "+it.Parsed.Server())
	}
	want := "Germany 1 4.4.4.4:51820|فرانسه 5.5.5.5:51820|6.6.6.6 6.6.6.6:51820"
	if strings.Join(got, "|") != want {
		t.Fatalf("got %q, want %q", strings.Join(got, "|"), want)
	}
	if len(r.Skipped) != 1 || !strings.HasSuffix(r.Skipped[0].Source, "#4") {
		t.Fatalf("skipped = %+v", r.Skipped)
	}
	// In a file, those without a name are numbered.
	r = Import([]File{{Path: "all.txt", Data: []byte(awg("4.4.4.4:51820") + "\n" + awg("5.5.5.5:51820"))}})
	if len(r.Items) != 2 || r.Items[0].Name == r.Items[1].Name {
		t.Fatalf("got %+v", r)
	}
}
