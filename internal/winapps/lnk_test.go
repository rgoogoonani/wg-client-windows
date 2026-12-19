package winapps

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

func header(flags uint32) []byte {
	b := make([]byte, 0x4C)
	binary.LittleEndian.PutUint32(b, 0x4C)
	binary.LittleEndian.PutUint32(b[0x14:], flags)
	return b
}

func u16(s string) []byte {
	var b []byte
	for _, c := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}

func stringData(s string) []byte {
	b := binary.LittleEndian.AppendUint16(nil, uint16(len(utf16.Encode([]rune(s)))))
	return append(b, u16(s)...)
}

func linkInfoANSI(base, suffix string) []byte {
	// Header 0x1C bytes, then a minimal volume id, base path and suffix.
	vol := make([]byte, 0x11)
	binary.LittleEndian.PutUint32(vol, 0x11)
	hdr := make([]byte, 0x1C)
	volOff := 0x1C
	baseOff := volOff + len(vol)
	suffixOff := baseOff + len(base) + 1
	size := suffixOff + len(suffix) + 1
	binary.LittleEndian.PutUint32(hdr[0:], uint32(size))
	binary.LittleEndian.PutUint32(hdr[4:], 0x1C)
	binary.LittleEndian.PutUint32(hdr[8:], 1)
	binary.LittleEndian.PutUint32(hdr[0xC:], uint32(volOff))
	binary.LittleEndian.PutUint32(hdr[0x10:], uint32(baseOff))
	binary.LittleEndian.PutUint32(hdr[0x18:], uint32(suffixOff))
	b := append(hdr, vol...)
	b = append(b, append([]byte(base), 0)...)
	return append(b, append([]byte(suffix), 0)...)
}

func TestParseLinkInfo(t *testing.T) {
	b := header(hasIDList | hasLinkInfo | hasName | hasArgs | isUnicode)
	b = binary.LittleEndian.AppendUint16(b, 4)
	b = append(b, 0, 0, 0, 0) // an (empty) ID list
	b = append(b, linkInfoANSI(`C:\Games\Valorant\`, `VALORANT.exe`)...)
	b = append(b, stringData("Play Valorant")...)
	b = append(b, stringData("--launch-product=valorant")...)
	b = append(b, 0, 0, 0, 0) // terminal block
	l, err := ParseLink(b)
	if err != nil {
		t.Fatal(err)
	}
	if l.Target != `C:\Games\Valorant\VALORANT.exe` || l.Name != "Play Valorant" || l.Args != "--launch-product=valorant" {
		t.Fatalf("%+v", l)
	}
}

func TestParseEnvironmentBlock(t *testing.T) {
	t.Setenv("ProgramFiles", `C:\Program Files`)
	b := header(isUnicode)
	block := make([]byte, 8+260+520)
	binary.LittleEndian.PutUint32(block, uint32(len(block)))
	binary.LittleEndian.PutUint32(block[4:], envBlockSig)
	copy(block[8+260:], u16(`%ProgramFiles%\Discord\Update.exe`))
	b = append(b, block...)
	b = append(b, 0, 0, 0, 0)
	l, err := ParseLink(b)
	if err != nil {
		t.Fatal(err)
	}
	if l.Target != `C:\Program Files\Discord\Update.exe` {
		t.Fatalf("%q", l.Target)
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("hello"), make([]byte, 100), append(header(hasLinkInfo), 0xFF, 0xFF, 0xFF, 0x7F)} {
		if _, err := ParseLink(b); err == nil {
			t.Fatalf("accepted %x", b)
		}
	}
	// A link with no target (for example a shell folder) is an error too.
	if _, err := ParseLink(append(header(0), 0, 0, 0, 0)); err == nil {
		t.Fatal("accepted a link without target")
	}
}

func TestParseTruncatedNeverPanics(t *testing.T) {
	b := header(hasIDList | hasLinkInfo | hasName | hasArgs | isUnicode)
	b = binary.LittleEndian.AppendUint16(b, 4)
	b = append(b, 1, 2, 3, 4)
	b = append(b, linkInfoANSI(`C:\a\`, `b.exe`)...)
	b = append(b, stringData("name")...)
	for i := range b {
		_, _ = ParseLink(b[:i])
	}
}

func FuzzParseLink(f *testing.F) {
	f.Add(append(header(hasLinkInfo), linkInfoANSI(`C:\x\`, `y.exe`)...))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = ParseLink(b) })
}
