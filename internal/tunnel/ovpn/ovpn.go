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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
)

// Driver starts OpenVPN connections.
type Driver struct {
	// Exe is the openvpn executable.
	Exe string
	// WorkDir holds the temporary config files (must be private).
	WorkDir string
	// Prepare runs before each connection and returns extra config lines
	// (Windows: adapter selection, driver and DNS leak protection).
	Prepare func(ctx context.Context, req *tunnel.Request) ([]string, error)
	// Configure adjusts the command before it starts (Windows: hide the
	// console window, job object).
	Configure func(cmd *exec.Cmd)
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

// Connect implements tunnel.Driver.
func (d *Driver) Connect(ctx context.Context, req *tunnel.Request) (tunnel.Conn, error) {
	if req.Parsed == nil || req.Parsed.OVPN == nil {
		return nil, tunnel.Fatalf(tunnel.CodeConfigInvalid, "not an OpenVPN profile")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ov := req.Parsed.OVPN
	if _, err := os.Stat(d.Exe); err != nil {
		return nil, tunnel.Fatalf(tunnel.CodeOpenVPNMissing, "OpenVPN is not installed (%s)", filepath.Base(d.Exe))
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

	lines := []string{
		strings.TrimRight(ov.Text, "\n"),
		"# added by WG Client",
		fmt.Sprintf("management 127.0.0.1 %d", port),
		"management-client",
		"management-query-passwords",
		"management-hold",
		"auth-retry none",
		"verb 3",
	}
	if d.Prepare != nil {
		extra, err := d.Prepare(ctx, req)
		if err != nil {
			return nil, err
		}
		lines = append(lines, extra...)
	}
	if err := os.MkdirAll(d.WorkDir, 0o700); err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(d.WorkDir, randomName()+".ovpn")
	if err := os.WriteFile(cfgPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return nil, err
	}
	c := &Conn{logf: logf, done: make(chan struct{}), secret: sec, cfgPath: cfgPath}
	cleanup := true
	defer func() {
		if cleanup {
			c.dropConfig()
		}
	}()

	cmd := exec.Command(d.Exe, "--config", cfgPath)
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
	case strings.HasPrefix(line, ">STATE:"):
		// >STATE:time,STATE,description,local_ip,remote_ip,...
		f := strings.Split(strings.TrimPrefix(line, ">STATE:"), ",")
		if len(f) >= 2 {
			c.mu.Lock()
			c.state = f[1]
			if len(f) >= 4 && f[3] != "" {
				c.localIP = f[3]
			}
			switch {
			case f[1] == "CONNECTED":
				c.everUp = true
				c.tlsFailed = false
			case f[1] == "EXITING" && len(f) >= 3 && f[2] == "auth-failure":
				c.authFailed = true
			}
			c.mu.Unlock()
			c.logf("openvpn state: %s", f[1])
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

// DialContext dials through the tunnel (the system routes through it).
func (c *Conn) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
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
