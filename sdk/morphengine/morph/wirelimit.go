// SPDX-License-Identifier: Apache-2.0

// Package chimeramorph contains sender-only Chimera packet sizing policies.
package chimeramorph

const (
	// Conservative IPv6 header (40) + UDP (8) on the outer path.
	// Extension headers, nested encapsulation or lower actual PMTU require
	// an operator-chosen lower outer-path MTU. IPv4 without options uses less.
	OuterIPv6UDPOverhead = 48
	MinConfiguredPathMTU = 576
	MaxConfiguredPathMTU = 9000
)

// WirePayloadLimit bounds the encrypted UDP payload (NOT its inner IP packet).
// tunnelMTU is the TUN interface MTU; messageOverhead includes all WireGuard
// transport framing and authentication; maxMessage is the allocated limit.
// pathMTU=0 preserves the historical tunnelMTU + framing limit exactly.
// With a configured pathMTU, its UDP budget is independent of the TUN MTU.
// Upstream padding already present in the encrypted packet counts against
// this limit at the caller. This function never claims to discover actual PMTU.
func WirePayloadLimit(tunnelMTU, pathMTU, messageOverhead, maxMessage int) int {
	if tunnelMTU <= 0 || messageOverhead <= 0 || maxMessage <= 0 || messageOverhead > maxMessage {
		return 0
	}
	if pathMTU == 0 {
		if tunnelMTU >= maxMessage-messageOverhead {
			return maxMessage
		}
		return tunnelMTU + messageOverhead
	}
	if pathMTU < MinConfiguredPathMTU || pathMTU > MaxConfiguredPathMTU {
		return 0
	}
	ceiling := pathMTU - OuterIPv6UDPOverhead
	if ceiling < messageOverhead {
		return 0
	}
	if ceiling > maxMessage {
		ceiling = maxMessage
	}
	return ceiling
}
