// Package tunnel manages the lifetime of the active VPN connection: it starts
// the protocol driver, watches health, reconnects, records usage and
// broadcasts status changes.
package tunnel

import (
	"context"
	"net"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/config"
	"github.com/rgoogoonani/wg-client-windows/internal/stats"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
)

// State of the connection.
type State string

const (
	StateDisconnected  State = "disconnected"
	StateConnecting    State = "connecting"
	StateConnected     State = "connected"
	StateReconnecting  State = "reconnecting"
	StateDisconnecting State = "disconnecting"
	StateError         State = "error"
)

// Request describes a connection to establish.
type Request struct {
	ProfileID string
	Name      string
	Parsed    *config.Parsed
	Secret    store.Secret
	Settings  store.Settings
	Logf      func(format string, args ...any)
}

// SplitEnabled reports whether per-app routing is requested.
func (r *Request) SplitEnabled() bool {
	return r.Settings.Split.Mode == store.SplitInclude || r.Settings.Split.Mode == store.SplitExclude
}

// NeedsSplitEngine reports whether the connection must go through the split
// engine: per-app rules, or Iranian addresses sent directly.
func (r *Request) NeedsSplitEngine() bool {
	return r.SplitEnabled() || r.Settings.Split.BypassIranIPs
}

// Snapshot is a point-in-time view of a driver connection.
type Snapshot struct {
	Rx, Tx uint64 // cumulative bytes since the connection started
	// LastHandshake is the most recent WireGuard handshake (zero if none).
	LastHandshake time.Time
	// Up is set by drivers that know for certain the tunnel is established
	// (OpenVPN "CONNECTED"). WireGuard drivers leave it false and the
	// manager derives the state from LastHandshake.
	Up bool
	// SelfHealing is set by drivers whose protocol finds out by itself
	// that the server is gone and connects again (OpenVPN): pushing it
	// meanwhile would only start it over.
	SelfHealing bool
	// Full is set when all internet traffic goes through the tunnel
	// (except what the user sends around it): a kill switch then has to
	// close the internet while the tunnel is down.
	Full bool
	// Apps holds cumulative per-application usage (split tunnel only).
	Apps map[string]stats.Counter
	// LocalIP is the tunnel address assigned to this computer.
	LocalIP string
	// Detail is a short protocol specific status line for the UI / logs.
	Detail string
}

// Conn is an established (or establishing) driver connection.
type Conn interface {
	Snapshot() Snapshot
	// Done is closed when the connection failed permanently.
	Done() <-chan struct{}
	// Err returns the reason Done was closed.
	Err() error
	// Refresh re-resolves server names and rebinds sockets, used when the
	// tunnel looks stuck (for example after switching Wi-Fi networks).
	Refresh() error
	// DialContext dials through the VPN (used for IP lookups and latency).
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	Close() error
}

// Driver starts connections for one or more protocols.
type Driver interface {
	Connect(ctx context.Context, req *Request) (Conn, error)
}

// Status is what the UI shows.
type Status struct {
	State       State     `json:"state"`
	ProfileID   string    `json:"profileId,omitempty"`
	ProfileName string    `json:"profileName,omitempty"`
	Protocol    string    `json:"protocol,omitempty"`
	Since       time.Time `json:"since,omitempty"` // when the current connection was established
	Error       string    `json:"error,omitempty"`
	// ErrorCode is a stable identifier the UI translates.
	ErrorCode     string    `json:"errorCode,omitempty"`
	Warning       string    `json:"warning,omitempty"`
	Rx            uint64    `json:"rx"`
	Tx            uint64    `json:"tx"`
	RxRate        float64   `json:"rxRate"`
	TxRate        float64   `json:"txRate"`
	LastHandshake time.Time `json:"lastHandshake,omitempty"`
	LocalIP       string    `json:"localIp,omitempty"`
	PublicIP      string    `json:"publicIp,omitempty"`
	Country       string    `json:"country,omitempty"`
	LatencyMs     int       `json:"latencyMs,omitempty"`
	Split         bool      `json:"split"`
	KillSwitch    bool      `json:"killSwitch"`
	// Blocked is set while the kill switch keeps the internet closed
	// because the VPN is down. Disconnecting opens it.
	Blocked bool   `json:"blocked,omitempty"`
	Detail  string `json:"detail,omitempty"`
}
