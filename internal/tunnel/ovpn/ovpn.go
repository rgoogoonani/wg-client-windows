// Package ovpn runs OpenVPN profiles with the openvpn executable, driven
// through its management interface: credentials are passed in memory,
// status and traffic counters are read back, and the process is stopped
// cleanly.
package ovpn

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/serverdns"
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
	// Lookup finds the addresses of a server (default: serverdns.Default,
	// which works while a VPN that lost its server owns the DNS).
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)

	mu sync.Mutex
	// compat remembers the options that made old servers work, by profile.
	compat map[[32]byte][]string
}

// Platform adapts one connection to the operating system.
type Platform interface {
	// Lines returns extra config lines.
	Lines() []string
	// Server is called before each connection attempt with the address
	// OpenVPN is about to use.
	Server(ep netip.AddrPort)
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
	// Routes are the IPv4 networks the server announced, when it does not
	// take all traffic.
	Routes []netip.Prefix
	// DNS lists the DNS servers of the profile and the server. OpenVPN
	// itself leaves the computer's DNS settings alone.
	DNS []netip.Addr
	// Remote is the server address in use.
	Remote netip.AddrPort
}

// parseUpInfo reads OpenVPN's up environment (on Windows it says nothing
// about DNS servers, see netOptions).
func parseUpInfo(env map[string]string) UpInfo {
	var u UpInfo
	u.Dev = env["dev"]
	u.DevIndex, _ = strconv.Atoi(env["dev_idx"])
	u.LocalIP, _ = netip.ParseAddr(env["ifconfig_local"])
	u.LocalIPv6, _ = netip.ParseAddr(env["ifconfig_ipv6_local"])
	u.RouteGateway, _ = netip.ParseAddr(env["route_vpn_gateway"])
	u.RedirectGateway = env["redirect_gateway"] == "1" || env["route_redirect_gateway_ipv4"] == "1" || env["route_redirect_gateway_ipv4"] == "2"
	u.RedirectIPv6 = env["route_redirect_gateway_ipv6"] == "1" || env["route_redirect_gateway_ipv6"] == "2"
	return u
}

// Conn is a running OpenVPN connection.
type Conn struct {
	d       *Driver
	profile [][]string // the config's options, without inline blocks
	head    []string   // config lines before the profile ...
	text    string
	tail    []string // ... and after it
	proxied bool     // a proxy finds and reaches the server
	logf    func(string, ...any)
	ctx     context.Context // ends with Close
	cancel  context.CancelFunc

	mu      sync.Mutex
	cmd     *exec.Cmd
	mgmt    *management
	rx, tx  uint64
	state   string
	localIP string
	err     error
	lastLog string
	// authFailed / tlsFailed are learned from the log and state lines and
	// explain an exit.
	authFailed bool
	tlsFailed  bool
	closing    bool
	done       chan struct{}
	secret     secrets
	// tried are the reasons for which the process was already started
	// again with other options; retry holds those options until then.
	tried map[string]bool
	retry []string
	// next is the address to try next for each server name.
	next map[string]int
	used struct {
		host  string
		index int
	}
	pushed   []string // the server's options
	pushMore bool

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

// defaultLines come before the profile, which can change them.
var defaultLines = []string{
	// OpenVPN's own defaults wait up to five minutes between attempts and
	// two minutes for a server that does not answer.
	"connect-retry 1 15",
	"server-poll-timeout 20",
}

// dnsLines keep OpenVPN away from the computer's DNS: it reads the server's
// choice differently on every version, and its own block of all other DNS
// servers also hits the split engine and the lookup of the VPN server. The
// platform sets DNS up instead (UpInfo.DNS).
var dnsLines = []string{
	`pull-filter ignore "dhcp-option DNS"`, // and DNS6
	`pull-filter ignore "dns "`,
	`pull-filter ignore "block-outside-dns"`,
	`pull-filter ignore "register-dns"`,
}

// ours are profile options left out of the config, for the same reason.
func ours(o []string) bool {
	switch o[0] {
	case "dns", "block-outside-dns", "register-dns":
		return true
	case "dhcp-option":
		return len(o) > 1 && (o[1] == "DNS" || o[1] == "DNS6")
	}
	return false
}

// probeLines keep a test connection away from the computer's network
// settings: OpenVPN adds no routes (the unused route line makes it report
// the VPN gateway), ignores the server's gateway settings, and gives up
// after one try per server.
var probeLines = []string{
	"route-noexec",
	"route 0.0.0.0 0.0.0.0 vpn_gateway 9000",
	`pull-filter ignore "redirect-gateway"`,
	`pull-filter ignore "redirect-private"`,
	`pull-filter ignore "dhcp-option"`,
	"connect-retry-max 1",
	"resolv-retry 5",
}

// probeDropped are profile options a test connection leaves out, for the
// same reason (and dev-node, which would make OpenVPN wait for an adapter
// that the real connection may be using).
var probeDropped = map[string]bool{
	"redirect-gateway": true, "redirect-private": true, "dhcp-option": true, "dev-node": true,
}

// profileText is the part of a profile that OpenVPN reads.
func profileText(text string, probe bool) string {
	return config.FilterOVPN(text, func(o []string) bool {
		return !ours(o) && !(probe && probeDropped[o[0]])
	})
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

	c := &Conn{
		d: d, logf: logf, done: make(chan struct{}), secret: sec, probe: probe,
		profile: config.OVPNOptions(ov.Text),
		tried:   map[string]bool{}, next: map[string]int{},
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	c.text = profileText(ov.Text, probe)
	for _, o := range c.profile {
		c.proxied = c.proxied || o[0] == "http-proxy" || o[0] == "socks-proxy"
	}
	c.head = append(append(c.head, defaultLines...), dnsLines...)
	if probe {
		c.head = append(c.head, "server-poll-timeout 10")
	}
	c.tail = []string{
		"management-client",
		"management-query-passwords",
		"management-query-remote",
		"management-hold",
		"management-up-down",
		"auth-retry none",
		"verb 3",
		"mute 0", // the log is read, too
	}
	newPlatform := d.Platform
	if probe {
		c.tail = append(c.tail, probeLines...)
		newPlatform = d.ProbePlatform
	}
	if newPlatform != nil {
		p, err := newPlatform(ctx, req)
		if err != nil {
			c.cancel()
			return nil, err
		}
		c.platform = p
		c.tail = append(c.tail, p.Lines()...)
	}
	key := sha256.Sum256([]byte(ov.Text))
	d.mu.Lock()
	compat := d.compat[key]
	d.mu.Unlock()
	p, err := c.launch(ctx, exe, compat)
	if err != nil {
		c.cancel()
		if c.platform != nil {
			c.platform.Close()
		}
		return nil, err
	}
	go c.supervise(p, exe, compat, key)
	return c, nil
}

// process is one run of the openvpn program.
type process struct {
	exited   chan error
	mgmtDone chan struct{}
}

// launch starts OpenVPN with the profile and extra options and connects to
// its management interface.
func (c *Conn) launch(ctx context.Context, exe string, extra []string) (*process, error) {
	d := c.d
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, tunnel.Errorf(tunnel.CodeTunnelFailed, "management listener: %v", err)
	}
	defer ln.Close()
	lines := append([]string{"# added by Green Ping Client"}, c.head...)
	lines = append(lines, "# the profile", strings.TrimRight(c.text, "\n"), "# added by Green Ping Client",
		fmt.Sprintf("management 127.0.0.1 %d", ln.Addr().(*net.TCPAddr).Port))
	lines = append(append(lines, c.tail...), extra...)
	if err := os.MkdirAll(d.WorkDir, 0o700); err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(d.WorkDir, randomName()+".ovpn")
	// The config holds keys: it is removed as soon as it has been read.
	defer os.Remove(cfgPath)
	if err := os.WriteFile(cfgPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return nil, err
	}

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
	if d.Started != nil {
		d.Started(cmd.Process)
	}
	p := &process{exited: make(chan error, 1), mgmtDone: make(chan struct{})}
	logDone := make(chan struct{})
	go func() {
		c.readLog(out)
		close(logDone)
	}()
	go func() {
		// Wait closes the output pipe, so read it to the end first.
		<-logDone
		p.exited <- cmd.Wait()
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
	kill := func(err error) (*process, error) {
		_ = cmd.Process.Kill()
		<-p.exited
		return nil, err
	}
	var mgmt *management
	select {
	case a := <-acc:
		if a.err != nil {
			return kill(tunnel.Errorf(tunnel.CodeTunnelFailed, "OpenVPN management: %v", a.err))
		}
		mgmt = &management{conn: a.conn, logf: c.logf}
	case err := <-p.exited:
		c.mu.Lock()
		last := c.lastLog
		c.mu.Unlock()
		return nil, tunnel.Fatalf(tunnel.CodeConfigInvalid, "OpenVPN stopped: %v %s", err, last)
	case <-time.After(15 * time.Second):
		return kill(tunnel.Errorf(tunnel.CodeTunnelFailed, "OpenVPN did not start"))
	case <-ctx.Done():
		return kill(ctx.Err())
	case <-c.ctx.Done():
		return kill(c.ctx.Err())
	}
	c.mu.Lock()
	c.cmd, c.mgmt = cmd, mgmt
	closing := c.closing
	c.mu.Unlock()
	// OpenVPN starts with a hold, so all of these arrive before it goes on.
	mgmt.send("log on", "state on", "bytecount 1", holdRelease)
	if closing {
		mgmt.terminate()
	}
	go func() {
		c.readManagement(mgmt)
		close(p.mgmtDone)
	}()
	return p, nil
}

// supervise waits for the process to end, and starts it again when the
// server needs other options.
func (c *Conn) supervise(p *process, exe string, extra []string, key [32]byte) {
	for {
		err := <-p.exited
		// Let the last management messages (exit reason) arrive.
		select {
		case <-p.mgmtDone:
		case <-time.After(2 * time.Second):
		}
		c.mu.Lock()
		c.mgmt.close()
		retry := c.retry
		if c.closing || c.err != nil {
			retry = nil
		}
		if retry != nil {
			c.retry, c.authFailed, c.tlsFailed, c.state = nil, false, false, "RECONNECTING"
			c.mu.Unlock()
			extra = append(slices.Clone(extra), retry...)
			c.logf("openvpn: starting again with: %s", strings.Join(retry, "; "))
			if p, err = c.launch(c.ctx, exe, extra); err == nil {
				c.d.mu.Lock()
				if c.d.compat == nil {
					c.d.compat = map[[32]byte][]string{}
				}
				c.d.compat[key] = extra
				c.d.mu.Unlock()
				continue
			}
			c.mu.Lock()
			if !c.closing {
				c.err = err
			}
		} else if c.err == nil && !c.closing {
			c.err = c.exitError(err)
		}
		c.mu.Unlock()
		break
	}
	c.cancel()
	if c.platform != nil {
		c.platform.Close()
	}
	close(c.done)
}

// exitError explains an unexpected exit. c.mu is held.
func (c *Conn) exitError(err error) error {
	switch {
	case c.tried["cipher"] && c.authFailed && strings.Contains(c.lastLog, "cipher"):
		return tunnel.Fatalf(tunnel.CodeTunnelFailed, "no encryption method in common with the server: %s", c.lastLog)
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

// management is the conversation with the running process.
func (c *Conn) management() *management {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mgmt
}

func (c *Conn) readLog(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		c.mu.Lock()
		c.lastLog = line
		if strings.Contains(line, "TLS Error") || strings.Contains(line, "TLS handshake failed") {
			c.tlsFailed = true
		}
		c.mu.Unlock()
		if strings.Contains(line, " MANAGEMENT: ") {
			continue // our own conversation with it, logins included
		}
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

func (c *Conn) readManagement(mgmt *management) {
	sc := bufio.NewScanner(mgmt.conn)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		mgmt.answered(sc.Text())
		c.handle(mgmt, sc.Text())
	}
}

func (c *Conn) handle(mgmt *management, line string) {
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
	case strings.HasPrefix(line, ">LOG:"):
		c.handleLog(line)
	case strings.HasPrefix(line, ">REMOTE:"):
		go c.answerRemote(mgmt, strings.TrimPrefix(line, ">REMOTE:"))
	case strings.HasPrefix(line, ">UPDOWN:"):
		c.handleUpDown(strings.TrimPrefix(line, ">UPDOWN:"))
	case strings.HasPrefix(line, ">STATE:"):
		// >STATE:time,STATE,description,local_ip,remote_ip,...
		f := strings.Split(strings.TrimPrefix(line, ">STATE:"), ",")
		if len(f) >= 2 {
			connected := f[1] == "CONNECTED"
			c.mu.Lock()
			if !connected || c.platform == nil {
				c.state = f[1]
			}
			if len(f) >= 4 && f[3] != "" {
				c.localIP = f[3]
			}
			switch {
			case connected:
				c.tlsFailed, c.authFailed = false, false
				c.next[c.used.host] = c.used.index // it works: try it first again
				c.addNetOptions()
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
				// It counts as connected once it can be used: traffic that
				// starts while routes and DNS are being set gets lost.
				if err := c.platform.Up(c, info); err != nil {
					c.fail(tunnel.Errorf(tunnel.CodeTunnelFailed, "setting up the network failed: %v", err))
					return
				}
				c.mu.Lock()
				c.state = f[1]
				c.mu.Unlock()
			}
		}
	case strings.HasPrefix(line, ">PASSWORD:"):
		msg := strings.TrimPrefix(line, ">PASSWORD:")
		switch {
		case strings.HasPrefix(msg, "Verification Failed: 'Auth'"):
			// OpenVPN decides what follows: it ends (auth-failure), or asks
			// for the login again when only the server's session token had
			// expired, or tries later when the server asked for that.
			c.mu.Lock()
			c.authFailed = !strings.Contains(msg, "['TEMP")
			c.mu.Unlock()
		case strings.HasPrefix(msg, "Verification Failed"):
			c.fail(tunnel.Fatalf(tunnel.CodeAuthFailed, "the password was not accepted"))
		case strings.Contains(msg, "'Auth'"):
			mgmt.send("username \"Auth\" "+quote(c.secret.user), "password \"Auth\" "+quote(c.secret.pass))
		case strings.Contains(msg, "'Private Key'"):
			if c.secret.keyPass == "" {
				c.fail(tunnel.Fatalf(tunnel.CodeCredentialsRequired, "the private key needs a password"))
				return
			}
			mgmt.send("password \"Private Key\" " + quote(c.secret.keyPass))
		case strings.Contains(msg, "'HTTP Proxy'"):
			c.fail(tunnel.Fatalf(tunnel.CodeCredentialsRequired, "the HTTP proxy needs a password"))
		}
	case strings.HasPrefix(line, ">HOLD:"):
		mgmt.release()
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

// handleLog reads what OpenVPN tells only in its log.
func (c *Conn) handleLog(line string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if opts, more, ok := pushedOptions(line); ok {
		if !c.pushMore {
			c.pushed = nil
		}
		c.pushed, c.pushMore = append(c.pushed, opts...), more
		return
	}
	kind, lines := refusal(c.profile, line)
	if kind == "" || c.tried[kind] {
		return
	}
	c.tried[kind] = true
	c.retry = append(c.retry, lines...)
	go c.mgmt.terminate()
}

// addNetOptions completes upInfo with the profile's and the server's
// options. c.mu is held.
func (c *Conn) addNetOptions() {
	n := parseNetOptions(c.profile, c.pushed)
	u := &c.upInfo
	u.DNS = n.dns
	u.RedirectGateway = u.RedirectGateway || n.redirect4 && !c.probe
	u.RedirectIPv6 = u.RedirectIPv6 || n.redirect6 && !c.probe
	u.Routes = nil
	if !n.redirect4 {
		u.Routes = n.routes
	}
}

// answerRemote chooses the address for a connection attempt. OpenVPN would
// use the system's DNS, which leads into the tunnel that is down when it
// reconnects, and would not try a name's addresses in turn.
func (c *Conn) answerRemote(mgmt *management, msg string) {
	f := strings.Split(msg, ",")
	if len(f) < 3 || c.proxied {
		mgmt.send("remote ACCEPT")
		return
	}
	host, proto := f[0], strings.ToLower(f[2])
	port, err := strconv.ParseUint(f[1], 10, 16)
	if err != nil {
		mgmt.send("remote ACCEPT")
		return
	}
	lookup := c.d.Lookup
	if lookup == nil {
		lookup = serverdns.Default.Lookup
	}
	addrs, err := lookup(c.ctx, host)
	addrs = slices.DeleteFunc(slices.Clone(addrs), func(a netip.Addr) bool {
		return a.Is4() && strings.Contains(proto, "v6") || a.Is6() && strings.Contains(proto, "v4")
	})
	if err != nil || len(addrs) == 0 {
		c.logf("openvpn: looking up %s failed: %v", host, err)
		mgmt.send("remote ACCEPT")
		return
	}
	c.mu.Lock()
	i := c.next[host] % len(addrs)
	c.next[host] = i + 1
	c.used.host, c.used.index = host, i
	c.mu.Unlock()
	if c.platform != nil {
		c.platform.Server(netip.AddrPortFrom(addrs[i], uint16(port)))
	}
	if addrs[i].String() == host {
		mgmt.send("remote ACCEPT")
		return
	}
	mgmt.send(fmt.Sprintf("remote MOD %s %d", addrs[i], port))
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
	return tunnel.Snapshot{
		Rx: c.rx, Tx: c.tx, Up: c.state == "CONNECTED", SelfHealing: true,
		Full: c.upInfo.RedirectGateway, LocalIP: c.localIP, Detail: strings.ToLower(c.state),
	}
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
	c.management().send("signal SIGUSR1")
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
	if !c.probe {
		return d.DialContext(ctx, network, addr)
	}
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
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	addrs, err := c.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	var conn net.Conn
	for _, a := range addrs {
		if conn, err = d.DialContext(ctx, network, net.JoinHostPort(a.String(), port)); err == nil {
			break
		}
	}
	return conn, err
}

// publicDNS are asked through a test connection when the VPN's own DNS
// servers do not answer, or the server names none.
var publicDNS = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}

// Lookup finds names through a test connection; it is nil for others, where
// the system's DNS does that. Without it a test would use the DNS of the
// network the computer is on, which may answer with false addresses.
func (c *Conn) Lookup() func(ctx context.Context, host string) ([]netip.Addr, error) {
	if !c.probe {
		return nil
	}
	return c.lookup
}

func (c *Conn) lookup(ctx context.Context, host string) (addrs []netip.Addr, err error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	servers := slices.DeleteFunc(slices.Clone(c.Info().DNS), func(a netip.Addr) bool { return !a.Is4() })
	servers = append(servers, publicDNS...)
	for _, server := range append(servers, servers...) {
		r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return c.DialContext(ctx, network, net.JoinHostPort(server.String(), "53"))
		}}
		one, cancel := context.WithTimeout(ctx, 2*time.Second)
		addrs, err = r.LookupNetIP(one, "ip4", host)
		cancel()
		if err == nil || ctx.Err() != nil {
			break
		}
	}
	return addrs, err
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
	c.cancel()
	c.management().terminate()
	select {
	case <-c.done:
	case <-time.After(6 * time.Second):
		c.mu.Lock()
		cmd := c.cmd
		c.mu.Unlock()
		_ = cmd.Process.Kill()
		<-c.done
	}
}

// Close implements tunnel.Conn.
func (c *Conn) Close() error {
	c.stop()
	return nil
}

var _ tunnel.Conn = (*Conn)(nil)
