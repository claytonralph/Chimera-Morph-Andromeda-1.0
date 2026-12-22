// SPDX-License-Identifier: Apache-2.0

package ordinarypolicy

import (
	"net/netip"
	"testing"
)

func TestGatewayAdmissionNeutral(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Profile)
		fixed  bool
		good   bool
	}{
		{"ordinary", nil, true, true},
		{"no fixed port", nil, false, false},
		{"extensions", func(p *Profile) { p.BackendExtensions = true }, true, false},
		{"chimera engines", func(p *Profile) { p.AdvancedExecution, p.AdvisoryEngines = true, true }, true, true},
		{"non direct", func(p *Profile) { p.NonDirectCarrier = true }, true, false},
		{"no auto routes", func(p *Profile) { p.AutoRoutes = false }, true, false},
		{"dns", func(p *Profile) { p.DNSRequested = true }, true, false},
		{"mark", func(p *Profile) { p.PacketMark = true }, true, false},
		{"duplicate", func(p *Profile) { p.Peers = append(p.Peers, p.Peers[0]) }, true, false},
		{"broadcast", func(p *Profile) { p.Peers[0].Routes[0] = netip.MustParsePrefix("10.203.71.255/32") }, true, false},
		{"outside", func(p *Profile) { p.Peers[0].Routes[0] = netip.MustParsePrefix("10.203.72.2/32") }, true, false},
		{"server collision", func(p *Profile) { p.Peers[0].Routes[0] = netip.MustParsePrefix("10.203.71.1/32") }, true, false},
		{"network", func(p *Profile) { p.Peers[0].Routes[0] = netip.MustParsePrefix("10.203.71.0/32") }, true, false},
		{"broad route", func(p *Profile) { p.Peers[0].Routes[0] = netip.MustParsePrefix("10.203.71.0/24") }, true, false},
		{"no peers", func(p *Profile) { p.Peers = nil }, true, false},
		{"IPv6", func(p *Profile) { p.Addresses[0] = netip.MustParsePrefix("fd00::1/64") }, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Profile{AutoRoutes: true, Addresses: []netip.Prefix{netip.MustParsePrefix("10.203.71.1/24")}, Peers: []Peer{{Routes: []netip.Prefix{netip.MustParsePrefix("10.203.71.2/32")}}}}
			if tc.mutate != nil {
				tc.mutate(&p)
			}
			if err := ValidateGateway(p, tc.fixed); (err == nil) != tc.good {
				t.Fatal(err)
			}
		})
	}
}
