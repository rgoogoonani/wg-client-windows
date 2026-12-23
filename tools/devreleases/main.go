// Command devreleases stands in for GitHub's releases of wg-client, to try
// the app's update: one newer version with its files.
//
// For UI work, with a made up setup that downloads slowly:
//
//	devreleases -listen 127.0.0.1:8099 -rate 1500
//	WGC_DEV_RELEASES=http://127.0.0.1:8099 wgclient --dev-ui <dir>
//
// For the installed program (CI), with a real setup: -ca writes the
// certificate of the server, which Windows has to trust, and the hosts file
// sends api.github.com and github.com here.
//
//	devreleases -listen 127.0.0.1:443 -ca ca.crt -dir dist -version 1.2.3 -cut
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

const notes = `## Green Ping Client برای ویندوز — نسخهٔ آزمایشی

فایل ` + "`Green-Ping-Client-setup.exe`" + ` را دانلود و اجرا کنید (ویندوز ۱۰ یا ۱۱، ۶۴ بیتی).

### تازه‌ها
- نسخهٔ جدید در صفحهٔ خانه خبر داده می‌شود
- آپدیت از داخل **خود برنامه** نصب می‌شود

### رفع اشکال
- نام‌هایی مثل 7-Zip درست نشان داده می‌شوند

---

### English
A test version.

- New versions are announced on the home page.
- Updates install from **inside the app**.

SHA-256: ` + "`abc`" + ` (all hashes in ` + "`SHA256SUMS.txt`" + `)

**Licenses:** see [windows/README.md](https://github.com/rgoogoonani/wg-client/blob/HEAD/windows/README.md).
`

func main() {
	listen := flag.String("listen", "127.0.0.1:8099", "address")
	ca := flag.String("ca", "", "serve HTTPS as api.github.com and github.com, and write the certificate here")
	dir := flag.String("dir", "", "folder with the setup and SHA256SUMS.txt; without one a setup is made up")
	version := flag.String("version", "9.9.9-beta.1", "version of the release")
	rate := flag.Int("rate", 0, "kilobytes per second of downloads")
	cut := flag.Bool("cut", false, "break the first download off halfway")
	limit := flag.Bool("limit", false, "the API answers 403, as after too many questions")
	flag.Parse()

	setup := "Green-Ping-Client-" + *version + "-setup.exe"
	files := map[string][]byte{}
	if *dir == "" {
		files[setup] = bytes.Repeat([]byte("setup"), 9<<20/5)
		files["SHA256SUMS.txt"] = fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(files[setup]), setup)
	} else {
		for _, name := range []string{setup, "SHA256SUMS.txt"} {
			b, err := os.ReadFile(filepath.Join(*dir, name))
			if err != nil {
				log.Fatal(err)
			}
			files[name] = b
		}
	}

	const repo = "/rgoogoonani/wg-client/releases"
	scheme := "http://" + *listen
	if *ca != "" {
		scheme = "https://github.com"
	}
	tag := "windows-v" + *version
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos"+repo, func(w http.ResponseWriter, r *http.Request) {
		if *limit {
			http.Error(w, `{"message":"API rate limit exceeded"}`, http.StatusForbidden)
			return
		}
		type asset struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		}
		var assets []asset
		for name := range files {
			assets = append(assets, asset{name, scheme + repo + "/download/" + tag + "/" + name})
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"tag_name": "android-v99.0.0", "prerelease": true},
			{"tag_name": tag, "html_url": scheme + repo + "/tag/" + tag, "prerelease": strings.Contains(tag, "-beta"), "body": notes, "assets": assets},
		})
	})
	mux.HandleFunc("GET "+repo+".atom", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<feed xmlns="http://www.w3.org/2005/Atom"><entry><link rel="alternate" href="%s"/></entry></feed>`, scheme+repo+"/tag/"+tag)
	})
	var downloads atomic.Int32
	mux.HandleFunc("GET "+repo+"/download/"+tag+"/{file}", func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[r.PathValue("file")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		out := &slowWriter{ResponseWriter: w, rate: *rate << 10}
		if r.PathValue("file") == setup && downloads.Add(1) == 1 && *cut {
			out.left = len(body) / 2
		}
		http.ServeContent(out, r, "", time.Time{}, bytes.NewReader(body))
	})
	logged := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s%s %s", r.Method, r.Host, r.URL, r.Header.Get("Range"))
		mux.ServeHTTP(w, r)
	})
	srv := &http.Server{Addr: *listen, Handler: logged}
	log.Printf("%s on %s", tag, *listen)
	if *ca == "" {
		log.Fatal(srv.ListenAndServe())
	}
	cert, err := certificate(*ca, "api.github.com", "github.com")
	if err != nil {
		log.Fatal(err)
	}
	srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

// slowWriter keeps to a rate, and ends the connection after left bytes.
type slowWriter struct {
	http.ResponseWriter
	rate, left int
}

func (w *slowWriter) Write(b []byte) (int, error) {
	if w.left > 0 {
		if len(b) >= w.left {
			w.ResponseWriter.Write(b[:w.left])
			w.ResponseWriter.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
		w.left -= len(b)
	}
	if w.rate > 0 {
		time.Sleep(time.Duration(len(b)) * time.Second / time.Duration(w.rate))
	}
	return w.ResponseWriter.Write(b)
}

// certificate makes a certificate for hosts that is its own authority.
func certificate(file string, hosts ...string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "Green Ping Client test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              hosts,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, os.WriteFile(file, b, 0o644)
}
