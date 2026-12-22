// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package profile

import (
	"net/netip"
	"testing"
)

func TestNeutralRestrictedPlan(t *testing.T) {
	base := Config{Interface: InterfaceConfig{MTU: 1420, AutoRoutes: true, Addresses: []netip.Prefix{netip.MustParsePrefix("10.77.1.1/24")}}, Peers: []PeerConfig{{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.1.2/32")}}}}
	for _, tc := range []struct {
		name, iface string
		mutate      func(*Config)
		reject      bool
	}{
		{"valid", "chimera0", func(*Config) {}, false},
		{"bad interface", "a/b", func(*Config) {}, true},
		{"DNS", "chimera0", func(c *Config) { c.Interface.DNS = []netip.Addr{netip.MustParseAddr("192.0.2.53")} }, true},
		{"mark", "chimera0", func(c *Config) { c.Interface.FwMark = 1 }, true},
		{"default even with table off", "chimera0", func(c *Config) {
			c.Interface.AutoRoutes = false
			c.Peers[0].AllowedIPs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
		}, true},
		{"combined default-like coverage", "chimera0", func(c *Config) {
			c.Peers[0].AllowedIPs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/2"), netip.MustParsePrefix("64.0.0.0/2")}
		}, true},
		{"IPv6 MTU", "chimera0", func(c *Config) {
			c.Interface.MTU = 1200
			c.Peers[0].AllowedIPs = []netip.Prefix{netip.MustParsePrefix("2001:db8::/64")}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base.Snapshot()
			tc.mutate(&c)
			p, err := c.RestrictedNetworkPlan(tc.iface)
			if (err != nil) != tc.reject {
				t.Fatal(err)
			}
			if !tc.reject && (len(p.Routes) != 1 || p.Routes[0] != base.Peers[0].AllowedIPs[0]) {
				t.Fatal("route changed")
			}
		})
	}
}
