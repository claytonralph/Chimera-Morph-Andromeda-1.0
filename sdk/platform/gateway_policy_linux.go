// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// IPv4GatewayPolicy renders a candidate administrator-owned nftables policy.
// It does not install the policy, enable forwarding, replace existing tables,
// or assert that other firewall hooks permit forwarding. Only explicitly
// enrolled IPv4 peer addresses are included. The caller must retain the
// existing firewall's independent administrative ownership.
func IPv4GatewayPolicy(tunnel, egress string, peers []netip.Addr) (string, error) {
	if !gatewayInterfaceName(tunnel) || !gatewayInterfaceName(egress) ||
		tunnel == egress || tunnel == "lo" || egress == "lo" ||
		len(peers) == 0 || len(peers) > 256 {
		return "", errors.New("invalid ordinary gateway policy inputs")
	}
	ordered := slices.Clone(peers)
	seen := make(map[netip.Addr]bool, len(ordered))
	for _, peer := range ordered {
		if !peer.Is4() || !peer.IsGlobalUnicast() || seen[peer] {
			return "", errors.New("gateway requires unique usable IPv4 peer addresses")
		}
		seen[peer] = true
	}
	slices.SortFunc(ordered, func(a, b netip.Addr) int { return a.Compare(b) })
	addresses := make([]string, len(ordered))
	for i, peer := range ordered {
		addresses[i] = peer.String()
	}
	set := "{ " + strings.Join(addresses, ", ") + " }"
	// Create, rather than replace or flush, the dedicated table. The candidate
	// is one transaction and is intended for independent administrative review.
	// The forward hook leaves unrelated forwarding untouched, while explicitly
	// refusing other forwarded traffic on either side of this tunnel.
	var b strings.Builder
	fmt.Fprintln(&b, "create table inet chimera_ordinary_gateway")
	// Internet-only forwarding must not implicitly expose host services.
	// This hook is scoped to the tunnel; unrelated host input is unchanged.
	fmt.Fprintln(&b, "add chain inet chimera_ordinary_gateway input { type filter hook input priority filter; policy accept; }")
	fmt.Fprintf(&b, "add rule inet chimera_ordinary_gateway input iifname %q drop\n", tunnel)
	fmt.Fprintln(&b, "add chain inet chimera_ordinary_gateway forward { type filter hook forward priority filter; policy accept; }")
	// Block special-use destinations and corresponding return sources before
	// the enrolled-peer forwarding exceptions. Unrelated interfaces remain
	// outside this policy. No host INPUT access is granted by this table.
	excluded := ordinaryGatewayDestinationSet()
	fmt.Fprintf(&b, "add rule inet chimera_ordinary_gateway forward iifname %q ip daddr %s drop\n", tunnel, excluded)
	fmt.Fprintf(&b, "add rule inet chimera_ordinary_gateway forward oifname %q ip saddr %s drop\n", tunnel, excluded)
	fmt.Fprintf(&b, "add rule inet chimera_ordinary_gateway forward iifname %q oifname %q ip saddr %s ct state { new, established, related } accept\n", tunnel, egress, set)
	fmt.Fprintf(&b, "add rule inet chimera_ordinary_gateway forward iifname %q oifname %q ip daddr %s ct state { established, related } accept\n", egress, tunnel, set)
	fmt.Fprintf(&b, "add rule inet chimera_ordinary_gateway forward iifname %q drop\n", tunnel)
	fmt.Fprintf(&b, "add rule inet chimera_ordinary_gateway forward oifname %q drop\n", tunnel)
	fmt.Fprintln(&b, "add chain inet chimera_ordinary_gateway postrouting { type nat hook postrouting priority srcnat; policy accept; }")
	fmt.Fprintf(&b, "add rule inet chimera_ordinary_gateway postrouting iifname %q oifname %q ip saddr %s masquerade\n", tunnel, egress, set)
	return b.String(), nil
}
