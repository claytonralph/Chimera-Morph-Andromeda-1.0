// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"net"
	"time"

	"golang.org/x/sys/windows"
)

// hostHasIPv6 reports whether Windows runs IPv6 on the tunnel adapter. It can
// be turned off for the whole computer. A new adapter gets it after a moment.
func hostHasIPv6(iface string) bool {
	for try := 0; ; try++ {
		if ifi, err := net.InterfaceByName(iface); err == nil {
			row := windows.MibIpInterfaceRow{Family: windows.AF_INET6, InterfaceIndex: uint32(ifi.Index)}
			if windows.GetIpInterfaceEntry(&row) == nil {
				return true
			}
		}
		if try == 15 {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
}
