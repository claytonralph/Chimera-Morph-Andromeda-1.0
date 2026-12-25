// SPDX-License-Identifier: Apache-2.0

// V8.2 BIOCORE: THE REFLEXES. A local, on-demand, read-only health assessment.
// This code has no network, actuator, timers, learning side effects, or
// authority to modify crypto, packet routing, shaping profiles, or PMTU state.
package chimeramorph

import "time"

const V82MaxSampleAge = 5 * time.Second

// V82LocalPulse must be stamped inside the trusted Device GET path using
// synchronization-safe snapshots. It is not an attestation or remote report.
// Multiple flags may originate from the same socket failure and must NEVER
// be presented as independent proof of censorship or an attack.
type V82LocalPulse struct {
	CapturedAt          time.Time
	FeedbackLevel       uint8
	GuardSuspended      bool
	PacingSuspended     bool
	OversizeLatched     bool
	PathRecoveryPending bool
}

// V82Reflex is an operator-facing advisory only. No field is an instruction
// to automatically mutate the tunnel, change profiles, or probe the network.
type V82Reflex struct {
	State          string
	SuggestedCheck string
	Evidence       string
}

// EvaluateReflexV82 classifies a recent local snapshot without mutating it.
// Guard errors have priority over MTU ambiguity, which has priority over
// adaptive feedback. Old, future-dated and malformed samples fail closed.
func EvaluateReflexV82(p V82LocalPulse, now time.Time) V82Reflex {
	if p.CapturedAt.IsZero() || now.Before(p.CapturedAt) ||
		now.Sub(p.CapturedAt) > V82MaxSampleAge || p.FeedbackLevel > 2 ||
		(p.PacingSuspended && !p.GuardSuspended) {
		return V82Reflex{"invalid_or_stale_local_sample", "collect_new_local_snapshot", "unverified"}
	}
	switch {
	case p.GuardSuspended:
		return V82Reflex{"local_send_guard_active", "review_socket_errors_and_reachability", "local_observation_only"}
	case p.OversizeLatched:
		return V82Reflex{"optional_padding_size_guard", "verify_path_mtu_independently", "local_observation_only"}
	case p.FeedbackLevel == 2:
		return V82Reflex{"local_feedback_severe", "verify_end_to_end_reachability", "local_observation_only"}
	case p.FeedbackLevel == 1:
		return V82Reflex{"local_feedback_degraded", "observe_and_correlate", "local_observation_only"}
	case p.PathRecoveryPending:
		return V82Reflex{"optional_padding_recovery", "observe_recovery_without_probing", "local_observation_only"}
	default:
		return V82Reflex{"no_current_local_fault_signal", "observe_only", "insufficient_to_infer_reachability"}
	}
}
