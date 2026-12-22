// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"net/netip"
	"testing"
)

func TestLinuxExistingRouteOwnership(t *testing.T) {
	for _, tc := range []struct {
		name, route, expected string
		want                  bool
	}{
		{"host shorthand", "192.0.2.2 dev chimera0 scope link", "192.0.2.2/32", true},
		{"connected", "192.0.2.0/24 dev chimera0 proto kernel scope link src 192.0.2.1", "192.0.2.0/24", true},
		{"IPv6 connected", "2001:db8::/64 dev chimera0 proto kernel metric 256 pref medium", "2001:db8::/64", true},
		{"wrong address", "192.0.2.3 dev chimera0", "192.0.2.2/32", false},
		{"foreign device", "192.0.2.2 dev eth0", "192.0.2.2/32", false},
		{"multiple devices", "192.0.2.2 dev chimera0 dev eth0", "192.0.2.2/32", false},
		{"gateway", "192.0.2.2 via 192.0.2.1 dev chimera0", "192.0.2.2/32", false},
		{"multipath", "192.0.2.2 dev chimera0 nexthop via 192.0.2.1", "192.0.2.2/32", false},
		{"two routes", "192.0.2.2 dev chimera0\n192.0.2.2 dev chimera0", "192.0.2.2/32", false},
		{"wrong prefix", "192.0.2.0/24 dev chimera0", "192.0.2.2/32", false},
		{"unknown metadata", "192.0.2.2 dev chimera0 table 123", "192.0.2.2/32", false},
		{"down route", "192.0.2.2 dev chimera0 linkdown", "192.0.2.2/32", false},
		{"bad metric", "192.0.2.2 dev chimera0 metric -1", "192.0.2.2/32", false},
		{"bad source family", "192.0.2.2 dev chimera0 src 2001:db8::1", "192.0.2.2/32", false},
		{"default route", "default dev chimera0", "0.0.0.0/0", false},
		{"missing interface", "192.0.2.2 scope link", "192.0.2.2/32", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := linuxExistingRouteMatches(tc.route, netip.MustParsePrefix(tc.expected), "chimera0"); got != tc.want {
				t.Fatalf("decision %t, want %t", got, tc.want)
			}
		})
	}
}
