// SPDX-License-Identifier: Apache-2.0

//go:build windows

package awgadapter

import (
	"fmt"
	"unsafe"
)

var (
	procGetIpForwardTable = iphlpapi.NewProc("GetIpForwardTable")
	procGetIpNetTable     = iphlpapi.NewProc("GetIpNetTable")
)

func ipHelperTable(proc interface {
	Call(...uintptr) (uintptr, uintptr, error)
}) []byte {
	size := uint32(0)
	_, _, _ = proc.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	for attempt := 0; attempt < 3 && size > 0 && size < 4<<20; attempt++ {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
		if r == 0 {
			return buf
		}
		if r != 122 { // ERROR_INSUFFICIENT_BUFFER: the table grew, retry
			return nil
		}
	}
	return nil
}

// currentNetworkIdentity names the network by its default gateway (with the
// interface index) and, when known, the gateway's hardware address.
func currentNetworkIdentity() (gateway, mac string) {
	if procGetIpForwardTable.Find() != nil || procGetIpNetTable.Find() != nil {
		return "", ""
	}
	r, ok := parseDefaultRoute(ipHelperTable(procGetIpForwardTable))
	if !ok {
		return "", ""
	}
	return fmt.Sprintf("if%d/%s", r.ifIndex, r.gateway), parseNeighbourMAC(ipHelperTable(procGetIpNetTable), r.ifIndex, r.gateway)
}

// currentNetworkIdentitySupported reports whether currentNetworkIdentity can
// tell when the device has no network.
const currentNetworkIdentitySupported = true
