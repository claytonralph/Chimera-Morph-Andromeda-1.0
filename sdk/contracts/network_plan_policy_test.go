// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package contracts

import (
	"net/netip"
	"strings"
	"testing"
)

func TestOrdinaryNetworkCoverage(t *testing.T) {
	for _, tc := range []struct {
		name, addresses, routes string
		reject                  bool
	}{
		{"ipv4 default", "", "0.0.0.0/0", true},
		{"ipv6 default", "", "::/0", true},
		{"connected half", "10.1.1.1/1", "", true},
		{"ipv4 sibling halves", "", "0.0.0.0/2 64.0.0.0/2", true},
		{"ipv6 sibling halves", "", "8000::/2 c000::/2", true},
		{"mixed connected and peer", "10.1.1.1/2", "64.0.0.0/2", true},
		{"recursive collapse", "", "96.0.0.0/3 0.0.0.0/2 64.0.0.0/3", true},
		{"nested duplicates not coverage", "10.1.1.1/2", "0.0.0.0/2 0.0.0.0/3 0.0.0.0/2", false},
		{"nonadjacent", "", "0.0.0.0/2 128.0.0.0/2", false},
		{"different families", "", "0.0.0.0/2 4000::/2", false},
		{"ordinary dual stack", "10.44.0.1/24 fd00:44::1/64", "10.44.0.2/32 fd00:44::2/128", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NetworkPlan{Interface: "chimera0", MTU: 1420}
			for _, a := range strings.Fields(tc.addresses) {
				p.Addresses = append(p.Addresses, netip.MustParsePrefix(a))
			}
			for _, r := range strings.Fields(tc.routes) {
				p.Routes = append(p.Routes, netip.MustParsePrefix(r))
			}
			err := ValidateNetworkPlan(p)
			if (err != nil) != tc.reject {
				t.Fatalf("unexpected result: %v", err)
			}
			if tc.reject && !strings.Contains(err.Error(), "default-like") {
				t.Fatal(err)
			}
		})
	}
}
