//go:build windows

package split

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsOwnerFindsThisProcess(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	o := NewWindowsOwner()
	ap := netip.MustParseAddrPort(ln.Addr().String())
	app, ok := o.Lookup("tcp", ap)
	if !ok || app.PID != uint32(os.Getpid()) {
		t.Fatalf("tcp owner = %+v %v", app, ok)
	}
	exe, _ := os.Executable()
	if !strings.EqualFold(app.Name, filepath.Base(exe)) {
		t.Fatalf("name = %q, want %q", app.Name, filepath.Base(exe))
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	app, ok = o.Lookup("udp", netip.MustParseAddrPort(pc.LocalAddr().String()))
	if !ok || app.PID != uint32(os.Getpid()) {
		t.Fatalf("udp owner = %+v %v", app, ok)
	}
}
