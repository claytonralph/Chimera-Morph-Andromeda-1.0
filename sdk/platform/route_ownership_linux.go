// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"net/netip"
	"strconv"
	"strings"
)

// Only recognise one unambiguous direct route on the already owned interface.
// This is a conservative conflict check, not an ownership receipt: existing
// routes are never registered for deletion. Unknown output is rejected.
func linuxExistingRouteMatches(output string, expected netip.Prefix, iface string) bool {
	if !expected.IsValid() || expected.Bits() == 0 || !gatewayInterfaceName(iface) || len(output) > 4096 {
		return false
	}
	line := strings.TrimSpace(output)
	if strings.ContainsAny(line, "\r\n") {
		return false
	}
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return false
	}
	actual, err := netip.ParsePrefix(fields[0])
	if err != nil {
		addr, e := netip.ParseAddr(fields[0])
		if e != nil || addr.Zone() != "" {
			return false
		}
		actual = netip.PrefixFrom(addr, addr.BitLen())
	}
	if actual != expected || actual.Addr().Is4In6() {
		return false
	}
	seen := map[string]bool{}
	for i := 1; i < len(fields); i += 2 {
		key := fields[i]
		if i+1 >= len(fields) || seen[key] {
			return false
		}
		seen[key] = true
		value := fields[i+1]
		switch key {
		case "dev":
			if value != iface {
				return false
			}
		case "proto":
			if value != "kernel" && value != "boot" && value != "static" {
				return false
			}
		case "scope":
			if value != "link" {
				return false
			}
		case "src":
			addr, err := netip.ParseAddr(value)
			if err != nil || addr.Zone() != "" || addr.Is4In6() || addr.Is4() != expected.Addr().Is4() || !addr.IsGlobalUnicast() {
				return false
			}
		case "metric":
			if _, err := strconv.ParseUint(value, 10, 32); err != nil {
				return false
			}
		case "pref":
			if expected.Addr().Is4() || (value != "low" && value != "medium" && value != "high") {
				return false
			}
		default:
			// Reject indirect, multipath, policy-table, rejected and unknown
			// route types or attributes rather than interpreting them.
			return false
		}
	}
	return seen["dev"]
}
