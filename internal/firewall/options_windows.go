//go:build windows

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2021 WireGuard LLC. All Rights Reserved.
 * Copyright (C) 2026 Green Ping Client authors.
 */

package firewall

import (
	"errors"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Options selects which Windows Filtering Platform rules are installed.
// All rules live in a dynamic WFP session: they disappear automatically if
// the service process dies, so a crash can never leave the computer
// without internet.
type Options struct {
	// TunLUIDs are interfaces whose traffic is always allowed.
	TunLUIDs []uint64
	// BlockAll blocks every packet that does not use a TunLUIDs interface
	// (kill switch).
	BlockAll bool
	// AllowLAN permits local network ranges when BlockAll is set.
	AllowLAN bool
	// RestrictDNS, when true, blocks DNS (port 53) to every server except
	// DNSServers. It prevents DNS leaks through the physical network.
	RestrictDNS bool
	DNSServers  []netip.Addr
	// PermitApps are executables always allowed to use any interface (for
	// example openvpn.exe, which must reach the VPN server directly).
	PermitApps []string
	// PermitEndpoints are VPN server addresses always reachable, even
	// when the traffic comes from a kernel driver (OpenVPN DCO) rather
	// than a permitted program.
	PermitEndpoints []netip.AddrPort
	// BlockIPv6 blocks IPv6 outside the tunnel interfaces (used when the
	// VPN only carries IPv4, so IPv6 cannot leak around it).
	BlockIPv6 bool
}

// AlwaysPermit lists executables added to every rule set's PermitApps:
// the OpenVPN that runs test connections next to any tunnel. Set it once,
// before the first Enable.
var AlwaysPermit []string

// The rules in force: those of the current tunnel, or, while there is
// none, the guard that keeps the internet closed between two tunnels.
var state struct {
	mu      sync.Mutex
	session uintptr
	tunnel  *Options
	guard   *Options
	servers []netip.AddrPort
}

// maxServers bounds the remembered VPN server addresses.
const maxServers = 64

// Enable installs the firewall rules described by o. It replaces any rules
// previously installed by this process, without a gap between them.
func Enable(o Options) error {
	state.mu.Lock()
	defer state.mu.Unlock()
	state.tunnel = &o
	if err := apply(); err != nil {
		state.tunnel = nil
		_ = apply()
		return err
	}
	return nil
}

// Disable removes the tunnel's rules. The guard's rules take over when
// Hold asked for one.
func Disable() {
	state.mu.Lock()
	defer state.mu.Unlock()
	state.tunnel = nil
	_ = apply()
}

// Hold keeps the rules described by o in place whenever no tunnel has its
// own, until Release: a kill switch has to stay closed while the tunnel
// is being replaced, too.
func Hold(o Options) error {
	state.mu.Lock()
	defer state.mu.Unlock()
	state.guard = &o
	if state.tunnel != nil {
		return nil
	}
	return apply()
}

// Release ends Hold.
func Release() {
	state.mu.Lock()
	defer state.mu.Unlock()
	state.guard = nil
	if state.tunnel == nil {
		_ = apply()
	}
}

// PermitServer lets traffic to a VPN server pass, now and in the rules
// installed later (see Options.PermitEndpoints).
func PermitServer(ep netip.AddrPort) error {
	state.mu.Lock()
	defer state.mu.Unlock()
	ep = netip.AddrPortFrom(ep.Addr().Unmap(), ep.Port())
	if slices.Contains(state.servers, ep) {
		return nil
	}
	if len(state.servers) >= maxServers {
		state.servers = slices.Clone(state.servers[1:])
	}
	state.servers = append(state.servers, ep)
	if state.session == 0 {
		return nil
	}
	return apply()
}

// apply brings the installed rules in line with state. The new rules are
// in place before the old ones go; on failure the old ones stay.
func apply() error {
	o := state.tunnel
	if o == nil {
		o = state.guard
	}
	old := state.session
	if o == nil {
		state.session, state.servers = 0, nil
	} else {
		session, err := install(*o)
		if err != nil {
			return err
		}
		state.session = session
	}
	if old != 0 {
		fwpmEngineClose0(old)
	}
	return nil
}

// install adds rules in a new session.
func install(o Options) (uintptr, error) {
	session, err := createWfpSession()
	if err != nil {
		return 0, wrapErr(err)
	}
	o.PermitEndpoints = append(slices.Clone(o.PermitEndpoints), state.servers...)
	installer := func(session uintptr) error {
		bo, err := registerBaseObjects(session)
		if err != nil {
			return wrapErr(err)
		}
		if err := permitWireGuardService(session, bo, 15); err != nil {
			return wrapErr(err)
		}
		apps := slices.Clone(o.PermitApps)
		for _, app := range AlwaysPermit {
			if _, err := os.Stat(app); err == nil { // it may be gone since
				apps = append(apps, app)
			}
		}
		for _, app := range apps {
			if err := permitApp(session, bo, 15, app); err != nil {
				return wrapErr(err)
			}
		}
		for _, ep := range o.PermitEndpoints {
			if err := permitEndpoint(session, bo, 15, ep); err != nil {
				return wrapErr(err)
			}
		}
		if o.RestrictDNS {
			var ips []netip.Addr
			for _, a := range o.DNSServers {
				ips = append(ips, a.Unmap())
			}
			if err := blockDNS(ips, session, bo, 15, 14); err != nil {
				return wrapErr(err)
			}
		}
		if !o.BlockAll {
			if !o.BlockIPv6 {
				return nil
			}
			if err := permitLoopback(session, bo, 13); err != nil {
				return wrapErr(err)
			}
			for _, luid := range o.TunLUIDs {
				if err := permitTunInterface(session, bo, 12, luid); err != nil {
					return wrapErr(err)
				}
			}
			if err := permitDHCPIPv6(session, bo, 12); err != nil {
				return wrapErr(err)
			}
			if err := permitNdp(session, bo, 12); err != nil {
				return wrapErr(err)
			}
			if o.AllowLAN {
				if err := permitLAN(session, bo, 11); err != nil {
					return wrapErr(err)
				}
			}
			return blockIPv6(session, bo, 0)
		}
		if err := permitLoopback(session, bo, 13); err != nil {
			return wrapErr(err)
		}
		for _, luid := range o.TunLUIDs {
			if err := permitTunInterface(session, bo, 12, luid); err != nil {
				return wrapErr(err)
			}
		}
		if err := permitDHCPIPv4(session, bo, 12); err != nil {
			return wrapErr(err)
		}
		if err := permitDHCPIPv6(session, bo, 12); err != nil {
			return wrapErr(err)
		}
		if err := permitNdp(session, bo, 12); err != nil {
			return wrapErr(err)
		}
		if o.AllowLAN {
			if err := permitLAN(session, bo, 11); err != nil {
				return wrapErr(err)
			}
		}
		return blockAll(session, bo, 0)
	}
	if err := runTransaction(session, installer); err != nil {
		fwpmEngineClose0(session)
		return 0, wrapErr(err)
	}
	return session, nil
}

func appIDFromPath(path string) (*wtFwpByteBlob, error) {
	p, err := windows.UTF16PtrFromString(longPath(path))
	if err != nil {
		return nil, err
	}
	var appID *wtFwpByteBlob
	if err := fwpmGetAppIdFromFileName0(p, unsafe.Pointer(&appID)); err != nil {
		return nil, err
	}
	return appID, nil
}

// longPath expands 8.3 short names (C:\PROGRA~1\...): Windows matches
// a connection's program by its long path, so an app ID made from the
// short form would never match.
func longPath(path string) string {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return path
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(p, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		return path
	}
	return windows.UTF16ToString(buf[:n])
}

var allLayers = []struct {
	key  windows.GUID
	name string
}{
	{cFWPM_LAYER_ALE_AUTH_CONNECT_V4, "outbound IPv4"},
	{cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "inbound IPv4"},
	{cFWPM_LAYER_ALE_AUTH_CONNECT_V6, "outbound IPv6"},
	{cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "inbound IPv6"},
}

// permitApp allows all traffic of one executable.
func permitApp(session uintptr, bo *baseObjects, weight uint8, path string) error {
	appID, err := appIDFromPath(path)
	if err != nil {
		return err
	}
	defer fwpmFreeMemory0(unsafe.Pointer(&appID))
	cond := wtFwpmFilterCondition0{
		fieldKey:  cFWPM_CONDITION_ALE_APP_ID,
		matchType: cFWP_MATCH_EQUAL,
		conditionValue: wtFwpConditionValue0{
			_type: cFWP_BYTE_BLOB_TYPE,
			value: uintptr(unsafe.Pointer(appID)),
		},
	}
	filter := wtFwpmFilter0{
		providerKey:         &bo.provider,
		subLayerKey:         bo.filters,
		weight:              filterWeight(weight),
		flags:               cFWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
		numFilterConditions: 1,
		filterCondition:     &cond,
		action:              wtFwpmAction0{_type: cFWP_ACTION_PERMIT},
	}
	for _, l := range allLayers {
		dd, err := createWtFwpmDisplayData0("Permit "+l.name+" traffic for VPN helper", path)
		if err != nil {
			return err
		}
		filter.displayData = *dd
		filter.layerKey = l.key
		var id uint64
		if err := fwpmFilterAdd0(session, &filter, 0, &id); err != nil {
			return err
		}
	}
	return nil
}

var lanV4 = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
}

var lanV6 = []netip.Prefix{
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// permitLAN allows traffic to and from private address ranges so printers,
// file shares and casting keep working while the kill switch is on.
func permitLAN(session uintptr, bo *baseObjects, weight uint8) error {
	if len(lanV4) == 0 {
		return errors.New("no ranges")
	}
	v4 := make([]*wtFwpV4AddrAndMask, len(lanV4))
	conds4 := make([]wtFwpmFilterCondition0, len(lanV4))
	for i, p := range lanV4 {
		a := p.Addr().As4()
		v4[i] = onHeap(wtFwpV4AddrAndMask{
			addr: uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3]),
			mask: ^uint32(0) << (32 - p.Bits()),
		})
		conds4[i] = wtFwpmFilterCondition0{
			fieldKey:  cFWPM_CONDITION_IP_REMOTE_ADDRESS,
			matchType: cFWP_MATCH_EQUAL,
			conditionValue: wtFwpConditionValue0{
				_type: cFWP_V4_ADDR_MASK,
				value: uintptr(unsafe.Pointer(v4[i])),
			},
		}
	}
	v6 := make([]*wtFwpV6AddrAndMask, len(lanV6))
	conds6 := make([]wtFwpmFilterCondition0, len(lanV6))
	for i, p := range lanV6 {
		v6[i] = onHeap(wtFwpV6AddrAndMask{addr: p.Addr().As16(), prefixLength: uint8(p.Bits())})
		conds6[i] = wtFwpmFilterCondition0{
			fieldKey:  cFWPM_CONDITION_IP_REMOTE_ADDRESS,
			matchType: cFWP_MATCH_EQUAL,
			conditionValue: wtFwpConditionValue0{
				_type: cFWP_V6_ADDR_MASK,
				value: uintptr(unsafe.Pointer(v6[i])),
			},
		}
	}
	add := func(layer windows.GUID, name string, conds []wtFwpmFilterCondition0) error {
		dd, err := createWtFwpmDisplayData0("Permit local network ("+name+")", "")
		if err != nil {
			return err
		}
		f := wtFwpmFilter0{
			displayData:         *dd,
			providerKey:         &bo.provider,
			layerKey:            layer,
			subLayerKey:         bo.filters,
			weight:              filterWeight(weight),
			numFilterConditions: uint32(len(conds)),
			filterCondition:     &conds[0],
			action:              wtFwpmAction0{_type: cFWP_ACTION_PERMIT},
		}
		var id uint64
		return fwpmFilterAdd0(session, &f, 0, &id)
	}
	if err := add(cFWPM_LAYER_ALE_AUTH_CONNECT_V4, "outbound IPv4", conds4); err != nil {
		return err
	}
	if err := add(cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "inbound IPv4", conds4); err != nil {
		return err
	}
	if err := add(cFWPM_LAYER_ALE_AUTH_CONNECT_V6, "outbound IPv6", conds6); err != nil {
		return err
	}
	err := add(cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "inbound IPv6", conds6)
	// The conditions point at these values only through uintptr.
	runtime.KeepAlive(v4)
	runtime.KeepAlive(v6)
	return err
}

// blockIPv6 blocks all IPv6 traffic not permitted by a higher weight rule.
func blockIPv6(session uintptr, bo *baseObjects, weight uint8) error {
	filter := wtFwpmFilter0{
		providerKey: &bo.provider,
		subLayerKey: bo.filters,
		weight:      filterWeight(weight),
		action:      wtFwpmAction0{_type: cFWP_ACTION_BLOCK},
	}
	for _, l := range allLayers[2:] {
		dd, err := createWtFwpmDisplayData0("Block "+l.name+" outside the VPN", "")
		if err != nil {
			return err
		}
		filter.displayData = *dd
		filter.layerKey = l.key
		var id uint64
		if err := fwpmFilterAdd0(session, &filter, 0, &id); err != nil {
			return err
		}
	}
	return nil
}
