// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"net/netip"
	"strings"
	"testing"
)

func TestGatewayAdmitsServerServicesBeforeTheTunnelDrop(t *testing.T) {
	peers := []netip.Addr{netip.MustParseAddr("10.203.71.2"), netip.MustParseAddr("10.203.71.3")}
	policy, err := IPv4GatewayServicePolicy("chimera0", "eth0", peers, 51831, 0, 18444)
	if err != nil {
		t.Fatal(err)
	}
	drop := strings.Index(policy, `input iifname "chimera0" drop`)
	for _, port := range []string{"dport 53 ", "dport 51831 ", "dport 18444 "} {
		i := strings.Index(policy, port)
		if i < 0 || i > drop {
			t.Fatalf("service %q not admitted before the drop:\n%s", port, policy)
		}
	}
	if strings.Contains(policy, "dport 0 ") {
		t.Fatal("a zero port was admitted")
	}
}
