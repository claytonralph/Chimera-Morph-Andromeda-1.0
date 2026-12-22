// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"net/netip"
	"strings"
)

// This conservative policy is for the internet-only gateway, not site-to-site
// or private network access. The special-use ranges are intentionally denied
// in their entirety, including any globally reachable exceptions within them.
// This does not establish the effective route or remote identity. An
// administrator must separately restrict local routes and host input.
var ordinaryGatewayExcludedDestinations = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func ordinaryGatewayDestinationSet() string {
	parts := make([]string, len(ordinaryGatewayExcludedDestinations))
	for i, prefix := range ordinaryGatewayExcludedDestinations {
		parts[i] = prefix.String()
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}
