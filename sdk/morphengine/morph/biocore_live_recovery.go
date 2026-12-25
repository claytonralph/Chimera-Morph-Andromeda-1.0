// SPDX-License-Identifier: Apache-2.0

// V10.6: read-only Recovery Monitor. Combines existing V8.2/V8.4 reflex,
// V10.2 Survival and V10.3 Contextual Memory, without network actuation.
package chimeramorph

type V106RecoveryReadout struct {
	Active                      bool
	Classification              string
	Reason                      string
	LocalSnapshot               string
	LocalErrorStreak            int
	HistoricalLocalErrorSamples uint16
	RecoveryVerified            bool
	ReconnectAuthorized         bool
	LiveAuthority               string
}

// V106AssessReadOnly consumes *already captured* per-peer diagnostic snapshots.
// V8.2/V8.4 must validate the source of the local reflex. Neither incoming
// authenticated activity nor accepted local sends prove remote delivery or
// end-to-end recovery. This function neither schedules probes nor reconnects.
// An old state is not retained after disabling a prerequisite.
func V106AssessReadOnly(enabled bool, survival V102LiveReadout, memory V103MemoryReadout, reflex V82Reflex) V106RecoveryReadout {
	out := V106RecoveryReadout{Classification: "disabled", Reason: "operator_or_prerequisite_off", LiveAuthority: "none"}
	if !enabled || !survival.Active || !memory.Active {
		return out
	}
	out.Active = true
	out.Classification = "abstain"
	out.Reason = "insufficient_verified_recovery_evidence"
	out.LocalSnapshot = reflex.State
	out.LocalErrorStreak = survival.Diagnosis.LocalErrorStreak
	out.HistoricalLocalErrorSamples = memory.LocalErrors
	switch {
	case reflex.Evidence != "local_observation_only" && reflex.Evidence != "insufficient_to_infer_reachability":
		out.Reason = "untrusted_or_missing_local_reflex"
	case survival.Research.State != V89Unverified || survival.Diagnosis.VerifiedReceiptStreak != 0 || survival.Diagnosis.SuspectedDelivery:
		// The device has NO authenticated remote probe receipt adapter.
		// If one appears, do not accept it as proof at this integration layer.
		out.Reason = "remote_proof_adapter_unavailable"
	case survival.Diagnosis.Classification == V102Contradictory || survival.Diagnosis.Classification == V102Stale:
		out.Reason = "contradictory_or_stale_survival_evidence"
	case reflex.State == "local_send_guard_active":
		out.Classification, out.Reason = "local_guard_attention", "existing_guard_suspended_local_only"
	case reflex.State == "optional_padding_size_guard":
		out.Classification, out.Reason = "local_size_guard_attention", "path_mtu_needs_independent_verification"
	case reflex.State == "optional_padding_recovery":
		out.Classification, out.Reason = "local_path_recovery_pending", "path_lease_is_not_remote_recovery"
	case reflex.State == "local_feedback_severe" || reflex.State == "local_feedback_degraded":
		out.Classification, out.Reason = "local_feedback_degraded", "correlate_without_reconnecting"
	case reflex.State != "no_current_local_fault_signal":
		out.Reason = "unrecognized_local_reflex_state"
	case survival.Diagnosis.LocalErrorStreak >= 3 || survival.Diagnosis.SuspectedLocal:
		out.Classification, out.Reason = "suspected_local_send_failure", "repeated_local_send_errors"
	case memory.LocalErrors >= 3:
		// Bounded samples are not independent outages or confirmed recovery.
		out.Classification, out.Reason = "historical_local_errors", "bounded_error_history_requires_correlation"
	case memory.LocalErrors > 0 && memory.LocalAccepted > 0:
		out.Classification, out.Reason = "mixed_local_observations", "event_order_and_remote_delivery_unknown"
	case memory.LocalErrors > 0:
		out.Classification, out.Reason = "limited_local_errors", "no_confirmed_remote_failure"
	case memory.LocalAccepted > 0:
		out.Classification, out.Reason = "local_send_accepted_only", "socket_acceptance_not_remote_delivery"
	case memory.InboundSeen || survival.Diagnosis.Classification == V102ReceiveOnly:
		out.Classification, out.Reason = "incoming_only", "authenticated_incoming_not_delivery_ack"
	default:
		out.Reason = "no_verified_fault_or_recovery_evidence"
	}
	return out
}
