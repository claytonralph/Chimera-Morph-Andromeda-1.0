// SPDX-License-Identifier: Apache-2.0

package chimeramorph

// BoundedProfileV70 is the initial local sender-side Living Policy prototype.
// It never increases optional padding relative to an explicitly selected
// V6.4 profile. No untrusted remote message can directly select a profile.
// Levels come from already-existing per-peer local/authenticated feedback:
//
//	0 = base profile, 1 = one step toward Performance, >=2 = Performance.
//
// Legacy 0 remains legacy even with V7 enabled (no surprise profile changes).
// Changes are local only; no peer negotiation or wire format is implemented.
// A future authenticated negotiation mechanism MUST have a separate review.
func BoundedProfileV70(configured ShapingProfile, feedbackLevel uint8) ShapingProfile {
	switch configured {
	case ShapingLegacy:
		return ShapingLegacy
	case ShapingPerformance:
		return ShapingPerformance
	case ShapingBalanced:
		if feedbackLevel == 0 {
			return ShapingBalanced
		}
		return ShapingPerformance
	case ShapingDiversity:
		if feedbackLevel == 0 {
			return ShapingDiversity
		}
		if feedbackLevel == 1 {
			return ShapingBalanced
		}
		return ShapingPerformance
	default:
		// Defensive fallback for corrupted/incompatible settings.
		return ShapingPerformance
	}
}
