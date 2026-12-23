//go:build !windows

package udpbind

import "github.com/amnezia-vpn/amneziawg-go/v3/conn"

func newBind() conn.Bind { return conn.NewDefaultBind() }
