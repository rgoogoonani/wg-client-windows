// Package ovpn runs OpenVPN profiles with the openvpn executable, driven
// through its management interface: credentials are passed in memory,
// status and traffic counters are read back, and the process is stopped
// cleanly.
package ovpn

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// Driver starts OpenVPN connections.
type Driver struct {
	// Exe is the openvpn executable; FindExe, when set, is asked instead
	// on every connection (OpenVPN may be installed later).
	Exe     string
	FindExe func() (string, error)
	// WorkDir holds the temporary config files (must be private).
	WorkDir string
	// Platform, when set, prepares each connection for the operating
	// system (Windows: network adapters, firewall rules, DNS).
	Platform func(ctx context.Context, req *tunnel.Request) (Platform, error)
	// ProbePlatform, when set, prepares each test connection (see Probe).
	ProbePlatform func(ctx context.Context, req *tunnel.Request) (Platform, error)
	// Configure adjusts the command before it starts (Windows: hide the
	// console window).
	Configure func(cmd *exec.Cmd)
	// Started is called once the process runs (Windows: tie its lifetime
	// to the service).
	Started func(p *os.Process)
}

// Platform adapts one connection to the operating system.
type Platform interface {
	// Lines returns extra config lines.
	Lines() []string
	// Up is called each time the tunnel is established (again after a
	// reconnect, possibly to another server).
	Up(c *Conn, info UpInfo) error
	// Close is called once, when the connection has ended.
	Close()
}

// UpInfo describes an established tunnel, from OpenVPN's up event.
type UpInfo struct {
	// Dev is the network adapter name and DevIndex its interface index
	// (0 when unknown).
	Dev      string
	DevIndex int
	// LocalIP / LocalIPv6 are the addresses assigned to this computer.
	LocalIP, LocalIPv6 netip.Addr
	// RedirectGateway / RedirectIPv6 are set when all traffic of that
	// family goes through the VPN.
	RedirectGateway, RedirectIPv6 bool
	// RouteGateway is the VPN-side next hop for routes (route_vpn_gateway).
	RouteGateway netip.Addr
	// DNS lists the DNS servers pushed by the server.
	DNS []netip.Addr
	// Remote is the server address in use.
	Remote netip.AddrPort
}

// parseUpInfo reads OpenVPN's up environment.
func parseUpInfo(env map[string]string) UpInfo {
	var u UpInfo
	u.Dev = env["dev"]
	u.DevIndex, _ = strconv.Atoi(env["dev_idx"])
	u.LocalIP, _ = netip.ParseAddr(env["ifconfig_local"])
	u.LocalIPv6, _ = netip.ParseAddr(env["ifconfig_ipv6_local"])
	u.RouteGateway, _ = netip.ParseAddr(env["route_vpn_gateway"])
	u.RedirectGateway = env["redirect_gateway"] == "1" || env["route_redirect_gateway_ipv4"] == "1" || env["route_redirect_gateway_ipv4"] == "2"
	u.RedirectIPv6 = env["route_redirect_gateway_ipv6"] == "1" || env["route_redirect_gateway_ipv6"] == "2"
	seen := map[netip.Addr]bool{}
	add := func(v string) {
		if a, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil && !seen[a] {
			seen[a] = true
			u.DNS = append(u.DNS, a)
		}
	}
	// Newer servers use --dns; older ones push "dhcp-option DNS". Keep
	// the order OpenVPN numbered them in.
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return naturalLess(keys[i], keys[j]) })
	for _, k := range keys {
		v := env[k]
		switch {
		case strings.HasPrefix(k, "dns_server_") && strings.Contains(k, "_address_"):
			add(v)
		case strings.HasPrefix(k, "foreign_option_"):
			f := strings.Fields(v)
			if len(f) == 3 && f[0] == "dhcp-option" && (f[1] == "DNS" || f[1] == "DNS6") {
				add(f[2])
			}
		}
	}
	return u
}

// naturalLess orders "x_2" before "x_10".
func naturalLess(a, b string) bool {
	for a != "" && b != "" {
		da, db := digits(a), digits(b)
		if da > 0 && db > 0 {
			na, _ := strconv.Atoi(a[:da])
			nb, _ := strconv.Atoi(b[:db])
			if na != nb {
				return na < nb
			}
			a, b = a[da:], b[db:]
			continue
		}
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		a, b = a[1:], b[1:]
	}
	return len(a) < len(b)
}

func digits(s string) int {
	n := 0
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	return n
}

// Conn is a running OpenVPN process.
type Conn struct {
	cmd  *exec.Cmd
	logf func(string, ...any)

	mu      sync.Mutex
	mgmt    net.Conn
	rx, tx  uint64
	state   string
	localIP string
	everUp  bool
	err     error
	lastLog string
	// authFailed / tlsFailed are learned from the log and state lines and
	// explain an exit.
	authFailed bool
	tlsFailed  bool
	closing    bool
	done       chan struct{}
	writeMu    sync.Mutex
	secret     secrets
	cfgPath    string
	removeCfg  sync.Once

	platform Platform
	// probe: a test connection that changes no routes; sockets reach the
	// VPN by binding to it.
	probe   bool
	collect string // "UP" / "DOWN" while an up-down environment arrives
	env     map[string]string
	upInfo  UpInfo
}

type secrets struct{ user, pass, keyPass string }

// quote escapes a value for the management interface.
func quote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func randomName() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// probeLines keep a test connection away from the computer's network
// settings: OpenVPN adds no routes (the unused route line makes it report
// the VPN gateway), ignores the server's DNS, gateway and firewall
// settings, and gives up after one try per server.
var probeLines = []string{
	"route-noexec",
	"route 0.0.0.0 0.0.0.0 vpn_gateway 9000",
	`pull-filter ignore "redirect-gateway"`,
	`pull-filter ignore "redirect-private"`,
	`pull-filter ignore "dhcp-option"`,
	`pull-filter ignore "dns"`,
	`pull-filter ignore "block-outside-dns"`,
	`pull-filter ignore "register-dns"`,
	"connect-retry-max 1",
	"server-poll-timeout 10",
	"resolv-retry 5",
}

// probeDropped are profile options a test connection leaves out, for the
// same reason (and dev-node, which would make OpenVPN wait for an adapter
// that the real connection may be using).
var probeDropped = map[string]bool{
	"redirect-gateway": true, "redirect-private": true, "dhcp-option": true, "dns": true,
	"block-outside-dns": true, "register-dns": true, "dev-node": true,
}

// probeProfile removes probeDropped options from a profile, leaving inline
// blocks such as <ca> untouched.
func probeProfile(text string) string {
	var b strings.Builder
	inline := ""
	for _, line := range strings.SplitAfter(text, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case inline != "":
			if strings.EqualFold(t, "</"+inline+">") {
				inline = ""
			}
		case strings.HasPrefix(t, "<") && strings.HasSuffix(t, ">") && !strings.HasPrefix(t, "</"):
			inline = strings.ToLower(strings.Trim(t, "<>"))
		default:
			if f := strings.Fields(t); len(f) > 0 && probeDropped[strings.ToLower(strings.TrimPrefix(f[0], "--"))] {
				continue
			}
		}
		b.WriteString(line)
	}
	return b.String()
}

// Connect implements tunnel.Driver.
func (d *Driver) Connect(ctx context.Context, req *tunnel.Request) (tunnel.Conn, error) {
	c, err := d.start(ctx, req, false)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Probe starts a profile for measurements only, next to whatever else is
// connected: OpenVPN changes no routes, DNS or firewall settings, and the
// VPN is reached through DialContext, or by sockets bound with
// TunnelAddr and SocketControl. The caller waits for Snapshot().Up and
// must Close the connection.
func (d *Driver) Probe(ctx context.Context, req *tunnel.Request) (*Conn, error) {
	return d.start(ctx, req, true)
}

func (d *Driver) start(ctx context.Context, req *tunnel.Request, probe bool) (*Conn, error) {
	if req.Parsed == nil || req.Parsed.OVPN == nil {
		return nil, tunnel.Fatalf(tunnel.CodeConfigInvalid, "not an OpenVPN profile")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ov := req.Parsed.OVPN
	exe := d.Exe
	if d.FindExe != nil {
		found, err := d.FindExe()
		if err != nil {
			return nil, err
		}
		exe = found
	}
	if _, err := os.Stat(exe); err != nil {
		return nil, tunnel.Fatalf(tunnel.CodeOpenVPNMissing, "OpenVPN is not installed (%s)", filepath.Base(exe))
	}
	sec := secrets{user: req.Secret.Username, pass: req.Secret.Password, keyPass: req.Secret.KeyPassword}
	if sec.user == "" {
		sec.user, sec.pass = ov.Username, ov.Password
	}
	if ov.NeedsCredentials && sec.user == "" {
		return nil, tunnel.Fatalf(tunnel.CodeCredentialsRequired, "this server needs a username and password")
	}
	logf := req.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "management listener: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	text := ov.Text
	if probe {
		text = probeProfile(text)
	}
	lines := []string{
		strings.TrimRight(text, "\n"),
		"# added by Green Ping Client",
		fmt.Sprintf("management 127.0.0.1 %d", port),
		"management-client",
		"management-query-passwords",
		"management-hold",
		"management-up-down",
		"auth-retry none",
		"verb 3",
	}
	newPlatform := d.Platform
	if probe {
		lines = append(lines, probeLines...)
		newPlatform = d.ProbePlatform
	}
	var platform Platform
	if newPlatform != nil {
		p, err := newPlatform(ctx, req)
		if err != nil {
			return nil, err
		}
		platform = p
		lines = append(lines, p.Lines()...)
	}
	closePlatform := platform != nil
	defer func() {
		if closePlatform {
			platform.Close()
		}
	}()
	if err := os.MkdirAll(d.WorkDir, 0o700); err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(d.WorkDir, randomName()+".ovpn")
	if err := os.WriteFile(cfgPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return nil, err
	}
	c := &Conn{logf: logf, done: make(chan struct{}), secret: sec, cfgPath: cfgPath, platform: platform, probe: probe}
	cleanup := true
	defer func() {
		if cleanup {
			c.dropConfig()
		}
	}()

	cmd := exec.Command(exe, "--config", cfgPath)
	cmd.Dir = d.WorkDir
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = cmd.Stdout
	if d.Configure != nil {
		d.Configure(cmd)
	}
	if err := cmd.Start(); err != nil {
		return nil, tunnel.Fatalf(tunnel.CodeOpenVPNMissing, "starting OpenVPN failed: %v", err)
	}
	c.cmd = cmd
	if d.Started != nil {
		d.Started(cmd.Process)
	}
	logDone := make(chan struct{})
	go func() {
		c.readLog(out)
		close(logDone)
	}()
	exited := make(chan error, 1)
	go func() {
		// Wait closes the output pipe, so read it to the end first.
		<-logDone
		exited <- cmd.Wait()
	}()

	// OpenVPN connects to our listener once it has read the config.
	type accepted struct {
		conn net.Conn
		err  error
	}
	acc := make(chan accepted, 1)
	go func() {
		conn, err := ln.Accept()
		acc <- accepted{conn, err}
	}()
	select {
	case a := <-acc:
		if a.err != nil {
			_ = cmd.Process.Kill()
			return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "OpenVPN management: %v", a.err)
		}
		c.mgmt = a.conn
	case err := <-exited:
		c.mu.Lock()
		last := c.lastLog
		c.mu.Unlock()
		return nil, tunnel.Fatalf(tunnel.CodeConfigInvalid, "OpenVPN stopped: %v %s", err, last)
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "OpenVPN did not start")
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		return nil, ctx.Err()
	}
	// The config (with its keys) has been read; remove it from disk.
	c.dropConfig()
	cleanup = false
	closePlatform = false
	mgmtDone := make(chan struct{})
	go func() {
		c.readManagement()
		close(mgmtDone)
	}()
	go func() {
		err := <-exited
		// Let the last management messages (exit reason) arrive.
		select {
		case <-mgmtDone:
		case <-time.After(2 * time.Second):
		}
		c.mu.Lock()
		if c.err == nil && !c.closing {
			c.err = c.exitError(err)
		}
		c.mu.Unlock()
		if c.mgmt != nil {
			c.mgmt.Close()
		}
		if c.platform != nil {
			c.platform.Close()
		}
		close(c.done)
	}()
	for _, cmdLine := range []string{"state on", "bytecount 1", "hold release"} {
		c.send(cmdLine)
	}
	return c, nil
}

// exitError explains an unexpected exit. c.mu is held.
func (c *Conn) exitError(err error) error {
	switch {
	case c.authFailed:
		return tunnel.Fatalf(tunnel.CodeAuthFailed, "the username or password was not accepted")
	case c.tlsFailed:
		return tunnel.Errorf(tunnel.CodeTLSFailed, "the secure handshake with the server failed: %s", c.lastLog)
	}
	msg := "OpenVPN stopped"
	if err != nil {
		msg += " (" + err.Error() + ")"
	}
	if c.lastLog != "" {
		msg += ": " + c.lastLog
	}
	return tunnel.Errorf(tunnel.CodeTunnelFailed, "%s", msg)
}

func (c *Conn) dropConfig() {
	c.removeCfg.Do(func() { _ = os.Remove(c.cfgPath) })
}

func (c *Conn) send(line string) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.mgmt == nil {
		return
	}
	_ = c.mgmt.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c.mgmt, line+"\n")
}

func (c *Conn) readLog(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		c.mu.Lock()
		c.lastLog = line
		if strings.Contains(line, "AUTH_FAILED") {
			c.authFailed = true
		}
		if strings.Contains(line, "TLS Error") || strings.Contains(line, "TLS handshake failed") {
			c.tlsFailed = true
		}
		c.mu.Unlock()
		c.logf("openvpn: %s", redact(line))
	}
}

// redact hides anything that looks like a credential in log lines.
func redact(s string) string {
	l := strings.ToLower(s)
	if strings.Contains(l, "password") && strings.Contains(l, "\"") {
		return "[redacted]"
	}
	return s
}

func (c *Conn) fail(err error) {
	c.mu.Lock()
	if c.err == nil {
		c.err = err
	}
	c.mu.Unlock()
	go c.stop()
}

func (c *Conn) readManagement() {
	sc := bufio.NewScanner(c.mgmt)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		c.handle(sc.Text())
	}
}

func (c *Conn) handle(line string) {
	switch {
	case strings.HasPrefix(line, ">BYTECOUNT:"):
		parts := strings.SplitN(strings.TrimPrefix(line, ">BYTECOUNT:"), ",", 2)
		if len(parts) == 2 {
			rx, _ := strconv.ParseUint(parts[0], 10, 64)
			tx, _ := strconv.ParseUint(parts[1], 10, 64)
			c.mu.Lock()
			c.rx, c.tx = rx, tx
			c.mu.Unlock()
		}
	case strings.HasPrefix(line, ">UPDOWN:"):
		c.handleUpDown(strings.TrimPrefix(line, ">UPDOWN:"))
	case strings.HasPrefix(line, ">STATE:"):
		// >STATE:time,STATE,description,local_ip,remote_ip,...
		f := strings.Split(strings.TrimPrefix(line, ">STATE:"), ",")
		if len(f) >= 2 {
			c.mu.Lock()
			c.state = f[1]
			if len(f) >= 4 && f[3] != "" {
				c.localIP = f[3]
			}
			connected := f[1] == "CONNECTED"
			switch {
			case connected:
				c.everUp = true
				c.tlsFailed = false
				if len(f) >= 6 {
					if ip, err := netip.ParseAddr(f[4]); err == nil {
						if port, err := strconv.ParseUint(f[5], 10, 16); err == nil {
							c.upInfo.Remote = netip.AddrPortFrom(ip, uint16(port))
						}
					}
				}
			case f[1] == "EXITING" && len(f) >= 3 && f[2] == "auth-failure":
				c.authFailed = true
			}
			info, apply := c.upInfo, connected && c.platform != nil
			c.mu.Unlock()
			c.logf("openvpn state: %s", f[1])
			if apply {
				if err := c.platform.Up(c, info); err != nil {
					c.fail(tunnel.Errorf(tunnel.CodeTunnelFailed, "setting up the network failed: %v", err))
				}
			}
		}
	case strings.HasPrefix(line, ">PASSWORD:"):
		msg := strings.TrimPrefix(line, ">PASSWORD:")
		switch {
		case strings.HasPrefix(msg, "Verification Failed"):
			c.fail(tunnel.Fatalf(tunnel.CodeAuthFailed, "the username or password was not accepted"))
		case strings.Contains(msg, "'Auth'"):
			c.send("username \"Auth\" " + quote(c.secret.user))
			c.send("password \"Auth\" " + quote(c.secret.pass))
		case strings.Contains(msg, "'Private Key'"):
			if c.secret.keyPass == "" {
				c.fail(tunnel.Fatalf(tunnel.CodeCredentialsRequired, "the private key needs a password"))
				return
			}
			c.send("password \"Private Key\" " + quote(c.secret.keyPass))
		case strings.Contains(msg, "'HTTP Proxy'"):
			c.fail(tunnel.Fatalf(tunnel.CodeCredentialsRequired, "the HTTP proxy needs a password"))
		}
	case strings.HasPrefix(line, ">HOLD:"):
		c.send("hold release")
	case strings.HasPrefix(line, ">FATAL:"):
		c.fail(tunnel.Fatalf(tunnel.CodeTunnelFailed, "OpenVPN: %s", strings.TrimPrefix(line, ">FATAL:")))
	}
}

// handleUpDown collects OpenVPN's up / down environment (sent right before
// the CONNECTED state).
func (c *Conn) handleUpDown(msg string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case msg == "UP" || msg == "DOWN":
		c.collect, c.env = msg, map[string]string{}
	case msg == "ENV,END":
		if c.collect == "UP" {
			remote := c.upInfo.Remote
			c.upInfo = parseUpInfo(c.env)
			c.upInfo.Remote = remote
			if c.upInfo.LocalIP.IsValid() {
				c.localIP = c.upInfo.LocalIP.String()
			}
		}
		c.collect, c.env = "", nil
	case strings.HasPrefix(msg, "ENV,") && c.env != nil:
		if k, v, ok := strings.Cut(strings.TrimPrefix(msg, "ENV,"), "="); ok {
			c.env[k] = v
		}
	}
}

// Info returns what is known about the established tunnel.
func (c *Conn) Info() UpInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.upInfo
}

// Snapshot implements tunnel.Conn.
func (c *Conn) Snapshot() tunnel.Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := tunnel.Snapshot{Rx: c.rx, Tx: c.tx, Up: c.state == "CONNECTED", LocalIP: c.localIP, Detail: strings.ToLower(c.state)}
	s.Reconnecting = c.everUp && c.state != "CONNECTED"
	return s
}

// Done implements tunnel.Conn.
func (c *Conn) Done() <-chan struct{} { return c.done }

// Err implements tunnel.Conn.
func (c *Conn) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Refresh restarts the connection inside OpenVPN (new handshake, routes
// re-applied) without stopping the process.
func (c *Conn) Refresh() error {
	c.send("signal SIGUSR1")
	return nil
}

// TunnelAddr is the VPN address (probes sourced from it use the tunnel).
func (c *Conn) TunnelAddr() netip.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	a, _ := netip.ParseAddr(c.localIP)
	return a
}

// DialContext dials through the tunnel: the system routes through it, or,
// for a test connection, the socket is bound to it.
func (c *Conn) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	if c.probe {
		ip := c.TunnelAddr()
		if !ip.Is4() {
			return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "the test connection has no IPv4 address")
		}
		switch network {
		case "tcp", "tcp4":
			network, d.LocalAddr = "tcp4", &net.TCPAddr{IP: ip.AsSlice()}
		case "udp", "udp4":
			network, d.LocalAddr = "udp4", &net.UDPAddr{IP: ip.AsSlice()}
		default:
			return nil, fmt.Errorf("%s is not available through the test connection", network)
		}
		d.Control = c.SocketControl()
	}
	return d.DialContext(ctx, network, addr)
}

// SocketControl binds sockets to the tunnel's adapter. It is set only for
// test connections, where no routes lead into the tunnel.
func (c *Conn) SocketControl() func(network, address string, rc syscall.RawConn) error {
	if !c.probe {
		return nil
	}
	return func(network, _ string, rc syscall.RawConn) error {
		return bindToTunnel(c.Info(), c.platform, network, rc)
	}
}

func (c *Conn) stop() {
	c.mu.Lock()
	if c.closing {
		c.mu.Unlock()
		<-c.done
		return
	}
	c.closing = true
	c.mu.Unlock()
	c.send("signal SIGTERM")
	select {
	case <-c.done:
	case <-time.After(6 * time.Second):
		_ = c.cmd.Process.Kill()
		<-c.done
	}
}

// Close implements tunnel.Conn.
func (c *Conn) Close() error {
	c.stop()
	c.dropConfig()
	return nil
}

var _ tunnel.Conn = (*Conn)(nil)
