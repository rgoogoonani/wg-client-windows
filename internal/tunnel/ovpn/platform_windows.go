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
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/rgoogoonani/wg-client-windows/internal/firewall"
	"github.com/rgoogoonani/wg-client-windows/internal/split"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
	"github.com/rgoogoonani/wg-client-windows/internal/winnet"
)

// Adapter names created for OpenVPN. OpenVPN picks a free adapter of the
// driver it needs (DCO when the config allows it, TAP otherwise); these
// make sure one of each exists.
const (
	DCOAdapterName = "Green Ping Client OpenVPN"
	TAPAdapterName = "Green Ping Client OpenVPN TAP"
	dcoHWID        = "ovpn-dco"
	tapHWID        = `root\tap0901`
)

// TestAdapterNames are the extra TAP adapters for test connections, which
// run next to the real one (see Driver.Probe). The service runs at most
// len(TestAdapterNames) tests at a time.
var TestAdapterNames = []string{"Green Ping Client OpenVPN Test 1", "Green Ping Client OpenVPN Test 2"}

// probeMetric is the interface metric of an adapter in use by a test
// connection: its network loses to every other route to the same place
// (the real connection's server may hand out the same addresses).
const probeMetric = 9000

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
			return newWinPlatform(ctx, req, exe, false)
		},
		ProbePlatform: func(ctx context.Context, req *tunnel.Request) (Platform, error) {
			exe, err := FindOpenVPN(appDir)
			if err != nil {
				return nil, err
			}
			return newWinPlatform(ctx, req, exe, true)
		},
		Configure: func(cmd *exec.Cmd) {
			cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
			if dir := filepath.Dir(cmd.Path); strings.EqualFold(dir, filepath.Join(appDir, "openvpn")) {
				cmd.Env = bundledSSLEnv(os.Environ(), dir)
			}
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

// ensureAdapters creates the app's adapters with OpenVPN's tapctl
// when they are missing (with probe, also the test adapters). It returns
// which drivers can be used.
func ensureAdapters(ctx context.Context, exe string, probe bool) (adapterKind, error) {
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
	tapNames := []string{TAPAdapterName}
	if probe {
		tapNames = append(tapNames, TestAdapterNames...)
	}
	for _, name := range tapNames {
		if names[name] {
			continue
		}
		if err := create(tapHWID, name); err != nil {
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
	// split: the split engine decides per app; OpenVPN adds no routes and
	// the VPN is reached by binding sockets to its adapter.
	split bool
	// probe: a test connection (Driver.Probe), routed like split mode.
	probe    bool
	vpnIndex atomic.Uint32

	mu       sync.Mutex
	firewall bool
	dnsLUID  winipcfg.LUID
	routes   []addedRoute
	// metricLUID is the adapter whose metric a test connection raised.
	metricLUID winipcfg.LUID
}

type addedRoute struct {
	luid winipcfg.LUID
	dst  netip.Prefix
	nh   netip.Addr
}

// splitRouteMetric keeps the VPN adapter's default route below every
// other one: only sockets bound to the adapter use it.
const splitRouteMetric = 9000

func (p *winPlatform) addRoute(luid winipcfg.LUID, dst netip.Prefix, nh netip.Addr, metric uint32) error {
	for _, r := range p.routes {
		if r.luid == luid && r.dst == dst && r.nh == nh {
			return nil
		}
	}
	err := luid.AddRoute(dst, nh, metric)
	if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return nil // someone else's route; leave it alone
	}
	if err != nil {
		return err
	}
	p.routes = append(p.routes, addedRoute{luid, dst, nh})
	return nil
}

// routeToServers sends the VPN servers' addresses over the physical
// network, so OpenVPN's own traffic never enters the capture adapter.
func (p *winPlatform) routeToServers(endpoints []netip.AddrPort) {
	gw, _, idx, err := winnet.DefaultGateway4()
	if err != nil {
		p.logf("openvpn: no physical gateway for server routes: %v", err)
		return
	}
	luid, err := winipcfg.LUIDFromIndex(idx)
	if err != nil {
		return
	}
	for _, ep := range endpoints {
		if !ep.Addr().Is4() {
			continue
		}
		if err := p.addRoute(luid, netip.PrefixFrom(ep.Addr(), 32), gw, 0); err != nil {
			p.logf("openvpn: route to server %s: %v", ep.Addr(), err)
		}
	}
}

// SplitDialer reaches the internet through the OpenVPN adapter (split
// mode on Windows).
func (c *Conn) SplitDialer() split.Dialer {
	p, ok := c.platform.(*winPlatform)
	if !ok || !p.split {
		return nil
	}
	return winnet.InterfaceDialer{Index: p.vpnIndex.Load}
}

func newWinPlatform(ctx context.Context, req *tunnel.Request, exe string, probe bool) (*winPlatform, error) {
	kinds, err := ensureAdapters(ctx, exe, probe)
	if err != nil {
		return nil, err
	}
	p := &winPlatform{req: req, exe: exe, kinds: kinds, logf: req.Logf, split: !probe && req.NeedsSplitEngine(), probe: probe}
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
	if p.split || p.probe {
		p.mu.Lock()
		p.routeToServers(p.endpoints)
		p.mu.Unlock()
	}
	return p, nil
}

func (p *winPlatform) Lines() []string {
	if p.probe {
		// Driver.Probe adds the routing lines. A TAP adapter is used when
		// there is one: its traffic is sent by openvpn.exe, which the
		// firewall lets through while another tunnel blocks the rest,
		// while DCO traffic comes from the kernel.
		if p.kinds.tap {
			return []string{"disable-dco"}
		}
		return nil
	}
	var lines []string
	if !p.kinds.dco {
		// Only TAP adapters are available.
		lines = append(lines, "disable-dco")
	}
	if p.split {
		// Routing is ours: OpenVPN adds no routes. The unused route line
		// makes OpenVPN report the VPN gateway (route_vpn_gateway).
		lines = append(lines, "route-noexec", "route 0.0.0.0 0.0.0.0 vpn_gateway 9000")
	}
	return lines
}

func (p *winPlatform) Up(c *Conn, info UpInfo) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.probe {
		return p.upProbe(info)
	}
	if luid, err := adapterLUID(info); err == nil {
		// A test connection that ended without cleaning up (the service
		// stopped) may have left this adapter's metric raised.
		restoreMetric(luid)
	}
	if p.split {
		return p.upSplit(info)
	}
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
	winnet.FlushDNSCache()
	return nil
}

func (p *winPlatform) upSplit(info UpInfo) error {
	luid, err := adapterLUID(info)
	if err != nil {
		return err
	}
	if info.Remote.IsValid() {
		p.routeToServers([]netip.AddrPort{info.Remote})
	}
	nh := netip.IPv4Unspecified()
	if info.RouteGateway.Is4() {
		nh = info.RouteGateway
	}
	if err := p.addRoute(luid, netip.MustParsePrefix("0.0.0.0/0"), nh, splitRouteMetric); err != nil {
		return fmt.Errorf("adding the VPN route: %w", err)
	}
	// DNS is answered by the split engine; the adapter's own servers would
	// only be tried (and blocked) by Windows.
	_ = luid.FlushDNS(windows.AF_INET)
	row, err := luid.Interface()
	if err != nil {
		return err
	}
	p.vpnIndex.Store(row.InterfaceIndex)
	return nil
}

// upProbe routes a test connection like split mode, and makes its adapter
// lose to every other interface.
func (p *winPlatform) upProbe(info UpInfo) error {
	luid, err := adapterLUID(info)
	if err != nil {
		return err
	}
	if iface, err := luid.IPInterface(windows.AF_INET); err == nil && (iface.UseAutomaticMetric || iface.Metric != probeMetric) {
		iface.UseAutomaticMetric = false
		iface.Metric = probeMetric
		if err := iface.Set(); err != nil {
			p.logf("openvpn test: raising the adapter metric: %v", err)
		} else {
			p.metricLUID = luid
		}
	}
	return p.upSplit(info)
}

// restoreMetric gives an adapter its automatic metric back if a test
// connection raised it.
func restoreMetric(luid winipcfg.LUID) {
	iface, err := luid.IPInterface(windows.AF_INET)
	if err != nil || iface.UseAutomaticMetric || iface.Metric != probeMetric {
		return
	}
	iface.UseAutomaticMetric = true
	_ = iface.Set()
}

// bindToTunnel pins a socket to the adapter of a test connection.
func bindToTunnel(info UpInfo, platform Platform, network string, rc syscall.RawConn) error {
	var index uint32
	if p, ok := platform.(*winPlatform); ok {
		index = p.vpnIndex.Load()
	}
	if index == 0 {
		luid, err := adapterLUID(info)
		if err != nil {
			return err
		}
		row, err := luid.Interface()
		if err != nil {
			return err
		}
		index = row.InterfaceIndex
	}
	fam := winipcfg.AddressFamily(windows.AF_INET)
	if strings.HasSuffix(network, "6") {
		fam = windows.AF_INET6
	}
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = winnet.SetUnicastInterface(windows.Handle(fd), fam, index) }); err != nil {
		return err
	}
	return serr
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
	winnet.FlushDNSCache()
	if p.metricLUID != 0 {
		restoreMetric(p.metricLUID)
		p.metricLUID = 0
	}
	p.vpnIndex.Store(0)
	for _, r := range p.routes {
		_ = r.luid.DeleteRoute(r.dst, r.nh)
	}
	p.routes = nil
}
