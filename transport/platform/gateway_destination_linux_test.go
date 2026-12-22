// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"net/netip"
	"strings"
	"testing"
)

func TestIPv4GatewayPolicyDestinationRuleOrdering(t *testing.T) {
	policy, err := IPv4GatewayPolicy("chimera0", "eth0", []netip.Addr{netip.MustParseAddr("10.203.71.2")})
	if err != nil {
		t.Fatal(err)
	}
	outboundDrop := "iifname \"chimera0\" ip daddr " + ordinaryGatewayDestinationSet() + " drop"
	inboundDrop := "oifname \"chimera0\" ip saddr " + ordinaryGatewayDestinationSet() + " drop"
	outbound := strings.Index(policy, outboundDrop)
	inbound := strings.Index(policy, inboundDrop)
	accept := strings.Index(policy, "ct state { new, established, related } accept")
	if outbound < 0 || inbound < 0 || accept < 0 || outbound >= accept || inbound >= accept {
		t.Fatal("destination protections do not precede forwarding admission")
	}
	for _, prefix := range ordinaryGatewayExcludedDestinations {
		if strings.Count(policy, " "+prefix.String()+",")+strings.Count(policy, " "+prefix.String()+" }") != 2 {
			t.Fatal("policy projection missing symmetric excluded range", prefix)
		}
	}
}
