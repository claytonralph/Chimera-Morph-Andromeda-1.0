// SPDX-License-Identifier: Apache-2.0

// V8.4: read-only, non-atomic, endpoint comparison for on-demand telemetry.
package chimeramorph

import "time"

// V84Endpoint is a copy of selected local safety indicators. It intentionally
// includes no identity, address, packet, key material, or operator setting.
type V84Endpoint struct {
	FeedbackLevel       uint8
	PathCeiling         int
	PathReductions      uint64
	GuardTrips          uint64
	GuardSuspended      bool
	PacingSuspended     bool
	OversizeLatched     bool
	PathRecoveryPending bool
}

// V84Consistency is a quality assessment, never an authorization decision.
// Equal endpoints DO NOT prove an atomic capture (ABA changes may be missed).
type V84Consistency struct {
	State    string
	Evidence string
}

func AssessConsistencyV84(window V83WindowAssessment, before, after V84Endpoint) V84Consistency {
	if window.Quality != "bounded_local_capture" || window.Evidence != "local_observation_unverified" ||
		before.FeedbackLevel > 2 || after.FeedbackLevel > 2 ||
		(before.PacingSuspended && !before.GuardSuspended) ||
		(after.PacingSuspended && !after.GuardSuspended) {
		return V84Consistency{State: "invalid_or_stale", Evidence: "unverified"}
	}
	if before != after {
		return V84Consistency{State: "changed_during_capture", Evidence: "non_atomic_local_comparison"}
	}
	return V84Consistency{State: "endpoint_states_unchanged", Evidence: "non_atomic_local_comparison"}
}

// EvaluateConsistentReflexV841 admits V8.2 advisory classification only when
// the V8.4 evidence window and endpoints are consistent. There is no live
// policy authority here. A matching before/after pair is still non-atomic.
func EvaluateConsistentReflexV841(window V83WindowAssessment, consistency V84Consistency, pulse V82LocalPulse, now time.Time) V82Reflex {
	if window.Quality != "bounded_local_capture" ||
		consistency.State != "endpoint_states_unchanged" ||
		consistency.Evidence != "non_atomic_local_comparison" {
		return V82Reflex{
			State:          "invalid_or_stale_local_sample",
			SuggestedCheck: "collect_new_local_snapshot",
			Evidence:       "unverified",
		}
	}
	return EvaluateReflexV82(pulse, now)
}
