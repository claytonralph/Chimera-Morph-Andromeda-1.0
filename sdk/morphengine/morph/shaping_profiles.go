// SPDX-License-Identifier: Apache-2.0

package chimeramorph

// ShapingProfile chooses the sender-only ceiling for *optional* Chimera padding.
// It never changes authenticated packet framing, base AWG padding, or timing.
// The actual extra bytes are still selected by the old sampler and restricted
// by the operator's cap, outer MTU, path learning, feedback and byte budgets.
// The zero value exactly preserves the previous V6.3 policy.
type ShapingProfile uint32

const (
	ShapingLegacy ShapingProfile = iota
	ShapingBalanced
	ShapingPerformance
	ShapingDiversity
)

func ValidShapingProfile(profile uint32) bool {
	return profile <= uint32(ShapingDiversity)
}

// ShapingPaddingCapV64 limits padding by original inner-IP size.
// Invalid profile, invalid packet size and invalid padding caps fail closed.
// For legacy mode V6.2 bulk-headroom is honored exactly as before.
// Performance  => (small 1/4, medium 1/8, bulk 0)
// Balanced     => (small 1, medium 1/2, bulk 1/4)
// Diversity    => (all sizes 1), still within external MTU and credit bounds.
func ShapingPaddingCapV64(configuredCap, innerSize int, bulkHeadroom bool, profile ShapingProfile) int {
	if configuredCap <= 0 || innerSize <= 0 {
		return 0
	}
	switch profile {
	case ShapingLegacy:
		return SchedulerPaddingCapV62(configuredCap, innerSize, bulkHeadroom)
	case ShapingBalanced:
		if innerSize <= SchedulerSmallMax {
			return configuredCap
		}
		if innerSize < SchedulerBulkMin {
			return configuredCap / 2
		}
		return configuredCap / 4
	case ShapingPerformance:
		if innerSize <= SchedulerSmallMax {
			return configuredCap / 4
		}
		if innerSize < SchedulerBulkMin {
			return configuredCap / 8
		}
		return 0
	case ShapingDiversity:
		return configuredCap
	default:
		return 0
	}
}
