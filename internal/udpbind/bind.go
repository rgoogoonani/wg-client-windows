// Package udpbind provides the UDP sockets of WireGuard tunnels.
package udpbind

import "github.com/amnezia-vpn/amneziawg-go/v3/conn"

// New returns the platform's default sockets, made to outlast a server that
// is away for a while.
func New() conn.Bind { return newBind() }
