package winapps

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// List returns installed games, running programs and Start menu shortcuts,
// merged.
func List() []App {
	self, _ := os.Executable()
	pd := os.Getenv("ProgramData")
	riot := riotGames(pd)
	games := append(append(steamGames(steamDir()), epicGames(pd)...), riot...)
	return merge(games, Running(), startMenu(len(riot) > 0), self)
}

func steamDir() string {
	for _, k := range []struct {
		root      registry.Key
		key, name string
	}{
		{registry.CURRENT_USER, `Software\Valve\Steam`, "SteamPath"},
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Valve\Steam`, "InstallPath"},
	} {
		h, err := registry.OpenKey(k.root, k.key, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		dir, _, err := h.GetStringValue(k.name)
		h.Close()
		if err == nil && dir != "" {
			return filepath.Clean(dir)
		}
	}
	return ""
}

// Running lists the executables of running processes this user can query.
func Running() []App {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	seen := map[string]bool{}
	var out []App
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		path, ok := processPath(e.ProcessID)
		if !ok || seen[strings.ToLower(path)] {
			continue
		}
		seen[strings.ToLower(path)] = true
		out = append(out, App{Name: DisplayName(path), Path: path, Running: true, Source: "running"})
	}
	return out
}

func processPath(pid uint32) (string, bool) {
	if pid == 0 || pid == 4 {
		return "", false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", false
	}
	return windows.UTF16ToString(buf[:n]), true
}

// startMenu lists programs behind the shortcuts of all users' and this
// user's Start menu. noRiot leaves out shortcuts that open Riot's client.
func startMenu(noRiot bool) []App {
	var roots []string
	if pd := os.Getenv("ProgramData"); pd != "" {
		roots = append(roots, filepath.Join(pd, `Microsoft\Windows\Start Menu\Programs`))
	}
	if ad := os.Getenv("APPDATA"); ad != "" {
		roots = append(roots, filepath.Join(ad, `Microsoft\Windows\Start Menu\Programs`))
	}
	var out []App
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.EqualFold(filepath.Ext(p), ".lnk") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil || len(b) > 1<<20 {
				return nil
			}
			l, err := ParseLink(b)
			if err != nil || noRiot && opensRiotGame(l) {
				return nil
			}
			target := shortcutTarget(l)
			if !strings.EqualFold(filepath.Ext(target), ".exe") || !isFile(target) {
				return nil
			}
			name := strings.TrimSuffix(filepath.Base(p), filepath.Ext(p))
			if strings.Contains(strings.ToLower(name), "uninstall") {
				return nil
			}
			out = append(out, App{Name: name, Path: target, Source: "start"})
			return nil
		})
	}
	return out
}

// DisplayName is the program's file description (for example "Discord"),
// else its file name without ".exe".
func DisplayName(path string) string {
	if d := fileDescription(path); d != "" {
		return d
	}
	return strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
}

func fileDescription(path string) string {
	var zero windows.Handle
	size, err := windows.GetFileVersionInfoSize(path, &zero)
	if err != nil || size == 0 {
		return ""
	}
	data := make([]byte, size)
	if err := windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&data[0])); err != nil {
		return ""
	}
	var tr *[2]uint16
	var trLen uint32
	if err := windows.VerQueryValue(unsafe.Pointer(&data[0]), `\VarFileInfo\Translation`, unsafe.Pointer(&tr), &trLen); err != nil || trLen < 4 {
		return ""
	}
	var p *uint16
	var n uint32
	key := fmt.Sprintf(`\StringFileInfo\%04x%04x\FileDescription`, tr[0], tr[1])
	if err := windows.VerQueryValue(unsafe.Pointer(&data[0]), key, unsafe.Pointer(&p), &n); err != nil || n == 0 {
		return ""
	}
	s := strings.TrimSpace(windows.UTF16PtrToString(p))
	if len(s) > 60 {
		return ""
	}
	return s
}

var (
	shell32           = windows.NewLazySystemDLL("shell32.dll")
	user32            = windows.NewLazySystemDLL("user32.dll")
	gdi32             = windows.NewLazySystemDLL("gdi32.dll")
	procExtractIconEx = shell32.NewProc("ExtractIconExW")
	procGetIconInfo   = user32.NewProc("GetIconInfo")
	procDestroyIcon   = user32.NewProc("DestroyIcon")
	procGetDC         = user32.NewProc("GetDC")
	procReleaseDC     = user32.NewProc("ReleaseDC")
	procGetObject     = gdi32.NewProc("GetObjectW")
	procGetDIBits     = gdi32.NewProc("GetDIBits")
	procDeleteObject  = gdi32.NewProc("DeleteObject")

	iconMu    sync.Mutex
	iconCache = map[string][]byte{}
)

type iconInfo struct {
	fIcon    int32
	xHotspot uint32
	yHotspot uint32
	hbmMask  windows.Handle
	hbmColor windows.Handle
}

type bitmap struct {
	bmType       int32
	bmWidth      int32
	bmHeight     int32
	bmWidthBytes int32
	bmPlanes     uint16
	bmBitsPixel  uint16
	bmBits       uintptr
}

type bitmapInfoHeader struct {
	biSize          uint32
	biWidth         int32
	biHeight        int32
	biPlanes        uint16
	biBitCount      uint16
	biCompression   uint32
	biSizeImage     uint32
	biXPelsPerMeter int32
	biYPelsPerMeter int32
	biClrUsed       uint32
	biClrImportant  uint32
}

// IconPNG returns the program's large icon as PNG (cached).
func IconPNG(path string) ([]byte, error) {
	key := strings.ToLower(path)
	iconMu.Lock()
	if b, ok := iconCache[key]; ok {
		iconMu.Unlock()
		return b, nil
	}
	iconMu.Unlock()
	b, err := extractIcon(path)
	if err != nil {
		return nil, err
	}
	iconMu.Lock()
	iconCache[key] = b
	iconMu.Unlock()
	return b, nil
}

func extractIcon(path string) ([]byte, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var large windows.Handle
	n, _, _ := procExtractIconEx.Call(uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&large)), 0, 1)
	if n == 0 || large == 0 {
		return nil, errors.New("no icon")
	}
	defer procDestroyIcon.Call(uintptr(large))
	var ii iconInfo
	if r, _, _ := procGetIconInfo.Call(uintptr(large), uintptr(unsafe.Pointer(&ii))); r == 0 {
		return nil, errors.New("GetIconInfo failed")
	}
	defer procDeleteObject.Call(uintptr(ii.hbmMask))
	if ii.hbmColor == 0 {
		return nil, errors.New("monochrome icon")
	}
	defer procDeleteObject.Call(uintptr(ii.hbmColor))
	var bm bitmap
	if r, _, _ := procGetObject.Call(uintptr(ii.hbmColor), unsafe.Sizeof(bm), uintptr(unsafe.Pointer(&bm))); r == 0 {
		return nil, errors.New("GetObject failed")
	}
	w, h := int(bm.bmWidth), int(bm.bmHeight)
	if w <= 0 || h <= 0 || w > 256 || h > 256 {
		return nil, errors.New("unexpected icon size")
	}
	color32, err := dibits(ii.hbmColor, w, h)
	if err != nil {
		return nil, err
	}
	hasAlpha := false
	for i := 3; i < len(color32); i += 4 {
		if color32[i] != 0 {
			hasAlpha = true
			break
		}
	}
	var mask []byte
	if !hasAlpha {
		if mask, err = dibits(ii.hbmMask, w, h); err != nil {
			return nil, err
		}
	}
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			i := (y*w + x) * 4
			a := color32[i+3]
			if !hasAlpha {
				a = 255
				if mask[i] != 0 { // white mask pixel = transparent
					a = 0
				}
			}
			r, g, b := color32[i+2], color32[i+1], color32[i]
			if hasAlpha && a > 0 && a < 255 {
				// Icon bitmaps are premultiplied; PNG is not.
				r, g, b = unpremul(r, a), unpremul(g, a), unpremul(b, a)
			}
			img.SetNRGBA(x, y, color.NRGBA{R: r, G: g, B: b, A: a})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func unpremul(c, a byte) byte {
	v := int(c) * 255 / int(a)
	if v > 255 {
		v = 255
	}
	return byte(v)
}

// dibits reads a bitmap as 32 bit top-down BGRA.
func dibits(bmp windows.Handle, w, h int) ([]byte, error) {
	dc, _, _ := procGetDC.Call(0)
	if dc == 0 {
		return nil, errors.New("GetDC failed")
	}
	defer procReleaseDC.Call(0, dc)
	hdr := bitmapInfoHeader{biWidth: int32(w), biHeight: -int32(h), biPlanes: 1, biBitCount: 32}
	hdr.biSize = uint32(unsafe.Sizeof(hdr))
	// BITMAPINFO = header + color table (room for 256 entries for 1 bpp masks).
	info := make([]byte, int(hdr.biSize)+256*4)
	*(*bitmapInfoHeader)(unsafe.Pointer(&info[0])) = hdr
	out := make([]byte, w*h*4)
	if r, _, _ := procGetDIBits.Call(dc, uintptr(bmp), 0, uintptr(h), uintptr(unsafe.Pointer(&out[0])), uintptr(unsafe.Pointer(&info[0])), 0); r == 0 {
		return nil, errors.New("GetDIBits failed")
	}
	return out, nil
}
