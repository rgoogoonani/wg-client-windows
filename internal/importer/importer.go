// Package importer turns user supplied files, zip archives and pasted text
// into parsed VPN configurations.
package importer

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/charmap"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
)

// Limits protecting against zip bombs and accidental huge selections.
const (
	MaxFileSize     = config.MaxConfigSize // a single config / referenced file
	MaxArchiveBytes = 64 << 20             // total uncompressed bytes per import
	MaxEntries      = 5000                 // files per import
	MaxNesting      = 2                    // zip inside zip inside zip
)

// File is one input file. Path uses forward slashes.
type File struct {
	Path string
	Data []byte
}

// Item is a successfully parsed configuration ready to be stored.
type Item struct {
	Name   string         // suggested display name
	Source string         // where it came from, e.g. "configs.zip/de/wg0.conf"
	Parsed *config.Parsed // parsed configuration
}

// Skipped describes an input that could not be imported.
type Skipped struct {
	Source string `json:"source"`
	Reason string `json:"reason"`
}

// Result of an import.
type Result struct {
	Items   []Item
	Skipped []Skipped
}

// configExts are extensions that are expected to hold a config; failures in
// these files are reported. Other files are only used if they parse.
var configExts = map[string]bool{".conf": true, ".ovpn": true, ".vpn": true, ".txt": true, ".awg": true, ".wg": true, "": true}

// auxExts hold certificates and keys referenced by OpenVPN configs; they are
// never reported as failed imports.
var auxExts = map[string]bool{".crt": true, ".pem": true, ".key": true, ".cer": true, ".p12": true, ".pfx": true, ".csr": true, ".auth": true}

func ext(p string) string { return strings.ToLower(path.Ext(p)) }

func cleanName(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	p = strings.TrimLeft(path.Clean("/"+p), "/")
	return p
}

// decodeZipName fixes file names stored in a legacy code page.
func decodeZipName(f *zip.File) string {
	name := f.Name
	if f.NonUTF8 || !utf8.ValidString(name) {
		if s, err := charmap.Windows1256.NewDecoder().String(name); err == nil && utf8.ValidString(s) {
			return s
		}
		return strings.ToValidUTF8(name, "_")
	}
	return name
}

type expander struct {
	files   []File
	total   int64
	skipped []Skipped
}

func (e *expander) add(f File, depth int) {
	if len(e.files) >= MaxEntries {
		e.skipped = append(e.skipped, Skipped{f.Path, "too many files in one import"})
		return
	}
	if isZip(f) {
		if depth >= MaxNesting {
			e.skipped = append(e.skipped, Skipped{f.Path, "zip archives nested too deeply"})
			return
		}
		e.expandZip(f, depth+1)
		return
	}
	e.files = append(e.files, f)
}

func isZip(f File) bool {
	return len(f.Data) >= 4 && bytes.Equal(f.Data[:4], []byte("PK\x03\x04")) || ext(f.Path) == ".zip"
}

func (e *expander) expandZip(f File, depth int) {
	zr, err := zip.NewReader(bytes.NewReader(f.Data), int64(len(f.Data)))
	if err != nil {
		e.skipped = append(e.skipped, Skipped{f.Path, "not a valid zip file"})
		return
	}
	base := strings.TrimSuffix(f.Path, path.Ext(f.Path))
	for _, zf := range zr.File {
		name := cleanName(decodeZipName(zf))
		if zf.FileInfo().IsDir() || name == "" {
			continue
		}
		parts := strings.Split(name, "/")
		hidden := false
		for _, p := range parts {
			if strings.HasPrefix(p, ".") || p == "__MACOSX" {
				hidden = true
			}
		}
		if hidden {
			continue
		}
		full := base + "/" + name
		if zf.Flags&0x1 != 0 {
			e.skipped = append(e.skipped, Skipped{full, "the zip file is password protected"})
			continue
		}
		limit := int64(MaxFileSize)
		if ext(name) == ".zip" {
			limit = MaxArchiveBytes
		}
		if zf.UncompressedSize64 > uint64(limit) {
			if configExts[ext(name)] || ext(name) == ".zip" {
				e.skipped = append(e.skipped, Skipped{full, "file is too large"})
			}
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			e.skipped = append(e.skipped, Skipped{full, "cannot read file from zip"})
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, limit+1))
		rc.Close()
		if err != nil || int64(len(data)) > limit {
			e.skipped = append(e.skipped, Skipped{full, "cannot read file from zip"})
			continue
		}
		e.total += int64(len(data))
		if e.total > MaxArchiveBytes {
			e.skipped = append(e.skipped, Skipped{f.Path, "archive is too large"})
			return
		}
		e.add(File{Path: full, Data: data}, depth)
	}
}

// Import parses every config found in the given files. Zip archives are
// expanded recursively; referenced OpenVPN files are resolved among all files.
func Import(inputs []File) Result {
	e := &expander{}
	for _, in := range inputs {
		in.Path = cleanName(in.Path)
		if in.Path == "" {
			in.Path = "config"
		}
		e.add(in, 0)
	}
	res := Result{Skipped: e.skipped}
	set := make(map[string][]byte, len(e.files))
	for _, f := range e.files {
		set[f.Path] = f.Data
	}

	for _, f := range e.files {
		x := ext(f.Path)
		if auxExts[x] || len(f.Data) == 0 {
			continue
		}
		if len(f.Data) > MaxFileSize {
			res.Skipped = append(res.Skipped, Skipped{f.Path, "file is too large"})
			continue
		}
		if !configExts[x] && !utf8.Valid(f.Data) && !looksUTF16(f.Data) {
			continue // binary file we don't know about
		}
		lookup := config.FileLookupFromMap(set, path.Dir(f.Path))
		items, err := parseFileContent(f.Path, string(f.Data), lookup)
		if err != nil {
			if configExts[x] {
				res.Skipped = append(res.Skipped, Skipped{f.Path, err.Error()})
			}
			continue
		}
		res.Items = append(res.Items, items...)
	}
	nameItems(res.Items)
	return res
}

func looksUTF16(b []byte) bool {
	return len(b) >= 2 && (b[0] == 0xFF && b[1] == 0xFE || b[0] == 0xFE && b[1] == 0xFF)
}

func parseFileContent(source, text string, lookup config.FileLookup) ([]Item, error) {
	keys := config.FindAmneziaKeys(text)
	if len(keys) > 0 && !strings.Contains(strings.ToLower(text), "[interface]") {
		var items []Item
		var lastErr error
		for i, k := range keys {
			p, err := config.ParseAmneziaKey(k, lookup)
			if err != nil {
				lastErr = err
				continue
			}
			src := source
			if len(keys) > 1 {
				src = fmt.Sprintf("%s #%d", source, i+1)
			}
			items = append(items, Item{Name: p.Name, Source: src, Parsed: p})
		}
		if len(items) == 0 {
			return nil, lastErr
		}
		return items, nil
	}
	p, err := config.Parse(text, lookup)
	if err != nil {
		if errors.Is(err, config.ErrNotAConfig) {
			return nil, errors.New("this file is not a VPN configuration")
		}
		return nil, err
	}
	return []Item{{Name: p.Name, Source: source, Parsed: p}}, nil
}

// Text imports pasted text: a whole config or any number of vpn:// keys.
func Text(text string) Result {
	var res Result
	items, err := parseFileContent("clipboard", text, nil)
	if err != nil {
		res.Skipped = append(res.Skipped, Skipped{"clipboard", err.Error()})
		return res
	}
	res.Items = items
	nameItems(res.Items)
	return res
}

// nameItems fills in display names derived from file names. When several
// files share a name (e.g. "Germany/wg0.conf" and "France/wg0.conf"), the
// parent folder is added to keep them apart.
func nameItems(items []Item) {
	baseOf := func(src string) string {
		src = strings.TrimSpace(strings.SplitN(src, " #", 2)[0])
		b := path.Base(src)
		return strings.TrimSuffix(b, path.Ext(b))
	}
	counts := map[string]int{}
	for _, it := range items {
		if it.Name == "" {
			counts[strings.ToLower(baseOf(it.Source))]++
		}
	}
	for i := range items {
		it := &items[i]
		if it.Name != "" {
			it.Name = SanitizeName(it.Name)
			continue
		}
		b := baseOf(it.Source)
		if counts[strings.ToLower(b)] > 1 {
			src := strings.SplitN(it.Source, " #", 2)[0]
			if dir := path.Base(path.Dir(src)); dir != "." && dir != "/" {
				b = dir + " - " + b
			}
			if n := strings.SplitN(it.Source, " #", 2); len(n) == 2 {
				b += " " + n[1]
			}
		}
		it.Name = SanitizeName(b)
	}
}

// SanitizeName makes a user visible profile name safe and tidy.
func SanitizeName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(strings.ReplaceAll(s, "_", " ")), " ")
	if utf8.RuneCountInString(s) > 64 {
		s = string([]rune(s)[:64])
	}
	if s == "" {
		s = "VPN"
	}
	return s
}
