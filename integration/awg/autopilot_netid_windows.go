// SPDX-License-Identifier: Apache-2.0

//go:build windows

package awgadapter

import (
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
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
	r, ok := defaultRoute4()
	if !ok {
		// A network can have IPv6 only.
		if r, ok = defaultRoute6(); ok {
			return fmt.Sprintf("if%d/%s", r.ifIndex, r.gateway), ""
		}
		return "", ""
	}
	return fmt.Sprintf("if%d/%s", r.ifIndex, r.gateway), parseNeighbourMAC(ipHelperTable(procGetIpNetTable), r.ifIndex, r.gateway)
}

// defaultRoute6 is the IPv6 default router with the lowest metric. The tunnel
// has none: its routes are two halves without a router.
func defaultRoute6() (defaultRoute, bool) {
	var table *windows.MibIpForwardTable2
	if windows.GetIpForwardTable2(windows.AF_INET6, &table) != nil || table == nil {
		return defaultRoute{}, false
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	best, found := defaultRoute{}, false
	for _, row := range table.Rows() {
		if row.DestinationPrefix.PrefixLength != 0 || row.NextHop.Family != windows.AF_INET6 {
			continue
		}
		gw := netip.AddrFrom16((*windows.RawSockaddrInet6)(unsafe.Pointer(&row.NextHop)).Addr)
		if gw.IsUnspecified() {
			continue
		}
		// Windows prefers the lowest sum of both; the IPv4 table has it added up.
		metric := row.Metric
		ifi := windows.MibIpInterfaceRow{Family: windows.AF_INET6, InterfaceIndex: row.InterfaceIndex}
		if windows.GetIpInterfaceEntry(&ifi) == nil {
			metric += ifi.Metric
		}
		if !found || metric < best.metric {
			best, found = defaultRoute{ifIndex: row.InterfaceIndex, gateway: gw, metric: metric}, true
		}
	}
	return best, found
}

// currentNetworkIdentitySupported reports whether currentNetworkIdentity can
// tell when the device has no network.
const currentNetworkIdentitySupported = true
