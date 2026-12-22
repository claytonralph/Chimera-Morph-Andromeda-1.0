// SPDX-License-Identifier: Apache-2.0

// Package chimeramorph contains sender-only padding policy safeguards.
package chimeramorph

// ApplyApprovedOuterMTU restricts optional encrypted UDP payload length using
// an operator-approved OUTER IP path ceiling. A zero ceiling disables this
// additional guard. It cannot expand the existing configured wire limit.
// IPv6+UDP (48 bytes) is a conservative minimum overhead; any other outer
// tunnels or headers require the operator to approve a lower ceiling.
// The function does not perform DPLPMTUD or attest the source of the MTU.
func ApplyApprovedOuterMTU(configuredUDPPayloadLimit, approvedOuterMTU int) int {
	if configuredUDPPayloadLimit <= 0 {
		return 0
	}
	if approvedOuterMTU == 0 {
		return configuredUDPPayloadLimit
	}
	if approvedOuterMTU < MinConfiguredPathMTU || approvedOuterMTU > MaxConfiguredPathMTU {
		return 0 // fail closed for invalid internal state
	}
	budget := approvedOuterMTU - OuterIPv6UDPOverhead
	if budget < configuredUDPPayloadLimit {
		return budget
	}
	return configuredUDPPayloadLimit
}
