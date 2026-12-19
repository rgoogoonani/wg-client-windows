//go:build windows

package firewall

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// permitEndpoint allows traffic to one VPN server address and port,
// whichever process (or kernel driver, like OpenVPN's DCO) sends it.
func permitEndpoint(session uintptr, baseObjects *baseObjects, weight uint8, ep netip.AddrPort) error {
	addr := ep.Addr().Unmap()
	var v6 wtFwpByteArray16
	conditions := []wtFwpmFilterCondition0{
		{
			fieldKey:  cFWPM_CONDITION_IP_REMOTE_PORT,
			matchType: cFWP_MATCH_EQUAL,
			conditionValue: wtFwpConditionValue0{
				_type: cFWP_UINT16,
				value: uintptr(ep.Port()),
			},
		},
		{fieldKey: cFWPM_CONDITION_IP_REMOTE_ADDRESS, matchType: cFWP_MATCH_EQUAL},
	}
	layers := [2]windows.GUID{cFWPM_LAYER_ALE_AUTH_CONNECT_V4, cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4}
	if addr.Is4() {
		b := addr.As4()
		conditions[1].conditionValue = wtFwpConditionValue0{_type: cFWP_UINT32, value: uintptr(binary.BigEndian.Uint32(b[:]))}
	} else {
		v6.byteArray16 = addr.As16()
		conditions[1].conditionValue = wtFwpConditionValue0{_type: cFWP_BYTE_ARRAY16_TYPE, value: uintptr(unsafe.Pointer(&v6))}
		layers = [2]windows.GUID{cFWPM_LAYER_ALE_AUTH_CONNECT_V6, cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6}
	}
	filter := wtFwpmFilter0{
		providerKey:         &baseObjects.provider,
		subLayerKey:         baseObjects.filters,
		weight:              filterWeight(weight),
		numFilterConditions: uint32(len(conditions)),
		filterCondition:     (*wtFwpmFilterCondition0)(unsafe.Pointer(&conditions[0])),
		action:              wtFwpmAction0{_type: cFWP_ACTION_PERMIT},
	}
	for i, layer := range layers {
		dir := "outbound"
		if i == 1 {
			dir = "inbound"
		}
		displayData, err := createWtFwpmDisplayData0(fmt.Sprintf("Permit VPN server %s (%s)", ep, dir), "")
		if err != nil {
			return wrapErr(err)
		}
		filter.displayData = *displayData
		filter.layerKey = layer
		filterID := uint64(0)
		if err := fwpmFilterAdd0(session, &filter, 0, &filterID); err != nil {
			return wrapErr(err)
		}
	}
	runtime.KeepAlive(&v6)
	runtime.KeepAlive(conditions)
	return nil
}
