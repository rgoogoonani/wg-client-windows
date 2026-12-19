// Package winapps finds the programs a user can pick for per-app routing:
// running processes, Start menu shortcuts and their icons. The shortcut
// parser is portable (and tested everywhere); the rest is Windows only.
package winapps

import (
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"unicode/utf16"
)

// Link is what a Windows shortcut (.lnk) points at.
type Link struct {
	Target string
	Args   string
	Name   string
}

const (
	hasIDList   = 0x1
	hasLinkInfo = 0x2
	hasName     = 0x4
	hasRelPath  = 0x8
	hasWorkDir  = 0x10
	hasArgs     = 0x20
	hasIconLoc  = 0x40
	isUnicode   = 0x80

	envBlockSig = 0xA0000001
)

var errBadLink = errors.New("not a shell link")

// ParseLink reads the target of a shell link (MS-SHLLINK): from LinkInfo
// (local base path + suffix) or, for links written with environment
// variables, from the EnvironmentVariableDataBlock.
func ParseLink(b []byte) (Link, error) {
	if len(b) < 0x4C || binary.LittleEndian.Uint32(b) != 0x4C {
		return Link{}, errBadLink
	}
	flags := binary.LittleEndian.Uint32(b[0x14:])
	off := 0x4C
	var l Link
	if flags&hasIDList != 0 {
		if off+2 > len(b) {
			return Link{}, errBadLink
		}
		off += 2 + int(binary.LittleEndian.Uint16(b[off:]))
	}
	if flags&hasLinkInfo != 0 {
		if off+4 > len(b) {
			return Link{}, errBadLink
		}
		size := int(binary.LittleEndian.Uint32(b[off:]))
		if size < 0x1C || off+size > len(b) {
			return Link{}, errBadLink
		}
		l.Target = linkInfoPath(b[off : off+size])
		off += size
	}
	// String data, in this order, each present only when flagged.
	unicode := flags&isUnicode != 0
	readString := func() (string, bool) {
		if off+2 > len(b) {
			return "", false
		}
		n := int(binary.LittleEndian.Uint16(b[off:]))
		off += 2
		if unicode {
			if off+2*n > len(b) {
				return "", false
			}
			u := make([]uint16, n)
			for i := range u {
				u[i] = binary.LittleEndian.Uint16(b[off+2*i:])
			}
			off += 2 * n
			return string(utf16.Decode(u)), true
		}
		if off+n > len(b) {
			return "", false
		}
		s := string(b[off : off+n])
		off += n
		return s, true
	}
	for _, f := range []uint32{hasName, hasRelPath, hasWorkDir, hasArgs, hasIconLoc} {
		if flags&f == 0 {
			continue
		}
		s, ok := readString()
		if !ok {
			return l, finish(l)
		}
		switch f {
		case hasName:
			l.Name = s
		case hasArgs:
			l.Args = s
		}
	}
	// Extra data blocks.
	for off+8 <= len(b) {
		size := int(binary.LittleEndian.Uint32(b[off:]))
		if size < 8 || off+size > len(b) {
			break
		}
		if binary.LittleEndian.Uint32(b[off+4:]) == envBlockSig && size >= 8+260+520 && l.Target == "" {
			l.Target = expandEnv(utf16z(b[off+8+260 : off+8+260+520]))
			if l.Target == "" {
				l.Target = expandEnv(cstr(b[off+8 : off+8+260]))
			}
		}
		off += size
	}
	return l, finish(l)
}

func finish(l Link) error {
	if l.Target == "" {
		return errors.New("shortcut has no file target")
	}
	return nil
}

func linkInfoPath(li []byte) string {
	headerSize := binary.LittleEndian.Uint32(li[4:])
	liFlags := binary.LittleEndian.Uint32(li[8:])
	if liFlags&0x1 == 0 {
		return "" // network share only
	}
	at := func(o uint32) uint32 { return binary.LittleEndian.Uint32(li[o:]) }
	if headerSize >= 0x24 && len(li) >= 0x24 {
		if base, suffix := at(0x1C), at(0x20); base != 0 && int(base) < len(li) {
			p := utf16z(li[base:])
			if suffix != 0 && int(suffix) < len(li) {
				p += utf16z(li[suffix:])
			}
			return p
		}
	}
	base, suffix := at(0x10), at(0x18)
	if base == 0 || int(base) >= len(li) {
		return ""
	}
	p := cstr(li[base:])
	if suffix != 0 && int(suffix) < len(li) {
		p += cstr(li[suffix:])
	}
	return p
}

func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func utf16z(b []byte) string {
	var u []uint16
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

// expandEnv expands %VAR% references the Windows way.
func expandEnv(s string) string {
	var out strings.Builder
	for {
		i := strings.IndexByte(s, '%')
		if i < 0 {
			break
		}
		j := strings.IndexByte(s[i+1:], '%')
		if j < 0 {
			break
		}
		name := s[i+1 : i+1+j]
		out.WriteString(s[:i])
		if v, ok := os.LookupEnv(name); ok {
			out.WriteString(v)
		} else {
			out.WriteString("%" + name + "%")
		}
		s = s[i+2+j:]
	}
	out.WriteString(s)
	return out.String()
}
