//go:build windows

package ovpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/rgoogoonani/wg-client-windows/internal/firewall"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// Adapter names created for OpenVPN. OpenVPN picks a free adapter of the
// driver it needs (DCO when the config allows it, TAP otherwise); these
// make sure one of each exists.
const (
	DCOAdapterName = "WG Client OpenVPN"
	TAPAdapterName = "WG Client OpenVPN TAP"
	dcoHWID        = "ovpn-dco"
	tapHWID        = `root\tap0901`
)

// FallbackDNS is used when a full-tunnel server pushes no DNS servers.
var FallbackDNS = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}

// FindOpenVPN returns the openvpn.exe to use: the copy installed with WG
// Client, else the official OpenVPN installation.
func FindOpenVPN(appDir string) (string, error) {
	candidates := []string{filepath.Join(appDir, "openvpn", "openvpn.exe")}
	for _, env := range []string{"ProgramW6432", "ProgramFiles"} {
		if pf := os.Getenv(env); pf != "" {
			candidates = append(candidates, filepath.Join(pf, "OpenVPN", "bin", "openvpn.exe"))
		}
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", tunnel.Fatalf(tunnel.CodeOpenVPNMissing, "OpenVPN is not installed")
}

// NewWindowsDriver returns the OpenVPN driver for the Windows service.
// appDir is the program folder, workDir a private folder for temporary
// configs.
func NewWindowsDriver(appDir, workDir string, logf func(string, ...any)) *Driver {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Driver{
		FindExe: func() (string, error) { return FindOpenVPN(appDir) },
		WorkDir: workDir,
		Platform: func(ctx context.Context, req *tunnel.Request) (Platform, error) {
			exe, err := FindOpenVPN(appDir)
			if err != nil {
				return nil, err
			}
			return newWinPlatform(ctx, req, exe)
		},
		Configure: func(cmd *exec.Cmd) {
			cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		},
		Started: func(p *os.Process) {
			if err := killWithService(p.Pid); err != nil {
				logf("openvpn: tying the process to the service failed: %v", err)
			}
		},
	}
}

var (
	jobOnce   sync.Once
	jobHandle windows.Handle
	jobErr    error
)

// killWithService puts the process in a job that Windows closes when the
// service exits, so openvpn.exe can never outlive it (and keep routes or a
// half-working tunnel after a crash).
func killWithService(pid int) error {
	jobOnce.Do(func() {
		jobHandle, jobErr = windows.CreateJobObject(nil, nil)
		if jobErr != nil {
			return
		}
		info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
		info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
		_, jobErr = windows.SetInformationJobObject(jobHandle, windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	})
	if jobErr != nil {
		return jobErr
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.AssignProcessToJobObject(jobHandle, h)
}

type adapterKind struct{ dco, tap bool }

// openVPNAdapters reports which kinds of OpenVPN adapters exist.
func openVPNAdapters() (adapterKind, map[string]bool) {
	var k adapterKind
	names := map[string]bool{}
	addrs, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludeAllInterfaces)
	if err != nil {
		return k, names
	}
	for _, a := range addrs {
		names[a.FriendlyName()] = true
		d := strings.ToLower(a.Description())
		switch {
		case strings.Contains(d, "data channel offload"):
			k.dco = true
		case strings.Contains(d, "tap-windows"):
			k.tap = true
		}
	}
	return k, names
}

var adapterMu sync.Mutex

// ensureAdapters creates the WG Client adapters with OpenVPN's tapctl
// when they are missing. It returns which drivers can be used.
func ensureAdapters(ctx context.Context, exe string) (adapterKind, error) {
	adapterMu.Lock()
	defer adapterMu.Unlock()
	kinds, names := openVPNAdapters()
	tapctl := filepath.Join(filepath.Dir(exe), "tapctl.exe")
	create := func(hwid, name string) error {
		if _, err := os.Stat(tapctl); err != nil {
			return errors.New("tapctl.exe not found")
		}
		cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(cctx, tapctl, "create", "--hwid", hwid, "--name", name)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	var errs []string
	if !names[DCOAdapterName] {
		if err := create(dcoHWID, DCOAdapterName); err != nil {
			errs = append(errs, "DCO: "+err.Error())
		} else {
			kinds.dco = true
		}
	}
	if !names[TAPAdapterName] {
		if err := create(tapHWID, TAPAdapterName); err != nil {
			errs = append(errs, "TAP: "+err.Error())
		} else {
			kinds.tap = true
		}
	}
	if !kinds.dco && !kinds.tap {
		return kinds, tunnel.Fatalf(tunnel.CodeDriverMissing, "the OpenVPN network driver is not installed (%s)", strings.Join(errs, "; "))
	}
	return kinds, nil
}

type winPlatform struct {
	req       *tunnel.Request
	exe       string
	kinds     adapterKind
	endpoints []netip.AddrPort
	logf      func(string, ...any)

	mu       sync.Mutex
	firewall bool
	dnsLUID  winipcfg.LUID
}

func newWinPlatform(ctx context.Context, req *tunnel.Request, exe string) (*winPlatform, error) {
	kinds, err := ensureAdapters(ctx, exe)
	if err != nil {
		return nil, err
	}
	p := &winPlatform{req: req, exe: exe, kinds: kinds, logf: req.Logf}
	if p.logf == nil {
		p.logf = func(string, ...any) {}
	}
	// Resolve the servers now, while DNS still works, so the kill switch
	// can let OpenVPN reach any of them when it reconnects.
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	seen := map[netip.AddrPort]bool{}
	for _, r := range req.Parsed.OVPN.Remotes {
		var ips []netip.Addr
		if ip, err := netip.ParseAddr(r.Host); err == nil {
			ips = []netip.Addr{ip}
		} else if found, err := net.DefaultResolver.LookupNetIP(rctx, "ip", r.Host); err == nil {
			ips = found
		}
		for _, ip := range ips {
			ap := netip.AddrPortFrom(ip.Unmap(), r.Port)
			if !seen[ap] {
				seen[ap] = true
				p.endpoints = append(p.endpoints, ap)
			}
		}
	}
	return p, nil
}

func (p *winPlatform) Lines() []string {
	var lines []string
	if !p.kinds.dco {
		// Only TAP adapters are available.
		lines = append(lines, "disable-dco")
	}
	return lines
}

func (p *winPlatform) Up(c *Conn, info UpInfo) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !info.RedirectGateway {
		// The server only routes some networks; the rest of the
		// computer's traffic (and DNS) stays as it is.
		p.logf("openvpn: the server routes only some networks; leaving DNS and firewall unchanged")
		return nil
	}
	luid, err := adapterLUID(info)
	if err != nil {
		return err
	}
	dns := info.DNS
	if len(dns) == 0 {
		dns = FallbackDNS
		if err := luid.SetDNS(windows.AF_INET, dns, nil); err != nil {
			return fmt.Errorf("setting DNS: %w", err)
		}
		p.dnsLUID = luid
	}
	endpoints := append([]netip.AddrPort(nil), p.endpoints...)
	if info.Remote.IsValid() {
		endpoints = append(endpoints, info.Remote)
	}
	s := p.req.Settings
	fw := firewall.Options{
		TunLUIDs:        []uint64{uint64(luid)},
		BlockAll:        s.KillSwitch,
		AllowLAN:        s.AllowLAN,
		RestrictDNS:     true,
		DNSServers:      dns,
		PermitApps:      []string{p.exe},
		PermitEndpoints: endpoints,
		BlockIPv6:       s.BlockIPv6 && !info.RedirectIPv6,
	}
	if err := firewall.Enable(fw); err != nil {
		return fmt.Errorf("firewall rules: %w", err)
	}
	p.firewall = true
	return nil
}

func adapterLUID(info UpInfo) (winipcfg.LUID, error) {
	if info.DevIndex > 0 {
		if luid, err := winipcfg.LUIDFromIndex(uint32(info.DevIndex)); err == nil {
			return luid, nil
		}
	}
	if info.Dev != "" {
		if ifc, err := net.InterfaceByName(info.Dev); err == nil {
			return winipcfg.LUIDFromIndex(uint32(ifc.Index))
		}
	}
	return 0, fmt.Errorf("cannot find the OpenVPN adapter %q (index %d)", info.Dev, info.DevIndex)
}

func (p *winPlatform) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.firewall {
		firewall.Disable()
		p.firewall = false
	}
	if p.dnsLUID != 0 {
		_ = p.dnsLUID.FlushDNS(windows.AF_INET)
		p.dnsLUID = 0
	}
}
