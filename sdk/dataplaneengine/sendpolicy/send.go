// SPDX-License-Identifier: Apache-2.0

// Chimera send-batch classification and local send-outcome policy.
// This code is independent of sockets, cryptographic keypairs and VPN devices.
package sendpolicy

import morph "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine/morph"

// Batch tracks data/keepalive mixing and optional-padding evidence without
// allocating a separate array on the high-throughput sequential send path.
type Batch struct {
	HasData      bool
	HasKeepalive bool
	AllDataSmall bool
	Evidence     morph.PathBatchEvidence
}

func NewBatch() Batch { return Batch{AllDataSmall: true} }

// Add consumes metadata only. SealedBytes includes all encrypted framing and
// optional padding; InnerBytes is the original pre-padding IP datagram length.
func (b *Batch) Add(keepalive bool, innerBytes, sealedBytes, optionalPadding int) {
	if keepalive {
		b.HasKeepalive = true
	} else {
		b.HasData = true
		if innerBytes <= 0 || innerBytes > morph.SchedulerSmallMax {
			b.AllDataSmall = false
		}
	}
	b.Evidence.Observe(sealedBytes, optionalPadding)
}

func PaceEligible(morphEnabled, timingEnabled, containsData, containsKeepalive bool) bool {
	return morphEnabled && timingEnabled && containsData && !containsKeepalive
}

// ScheduleEligible adds the existing size-based batch scheduler predicate.
func ScheduleEligible(b Batch, morphEnabled, timingEnabled, schedulerEnabled bool) bool {
	if !PaceEligible(morphEnabled, timingEnabled, b.HasData, b.HasKeepalive) {
		return false
	}
	return !schedulerEnabled || morph.SchedulerPaceBatch(b.Evidence.Packets, b.AllDataSmall)
}

// FailingEvidence deliberately discards whole-batch attribution on a socket
// error. Only an indexed, first-unsent single datagram may be considered for
// optional-padding learning. An index still is NOT verified path-MTU proof.
func FailingEvidence(indexed bool, firstUnsent, count int, packetBytes, optionalPadding int) morph.PathBatchEvidence {
	var evidence morph.PathBatchEvidence
	if indexed && firstUnsent >= 0 && firstUnsent < count {
		evidence.Observe(packetBytes, optionalPadding)
	}
	return evidence
}

// SendResult is a local kernel submission report, not an acknowledgment from
// the remote peer. It cannot be treated as end-to-end proof of delivery.
type SendResult struct {
	HasData         bool
	Submitted       bool
	Err             error
	MorphEnabled    bool
	AdaptiveEnabled bool
	SafetyEnabled   bool
	PathEnabled     bool
	Evidence        morph.PathBatchEvidence
}

type Outcome struct {
	CountAccepted            bool
	ObserveLocalAccepted     bool
	ObserveLocalFailure      bool
	GuardSuccess             bool
	GuardFailure             bool
	GuardReason              morph.SafetyFailure
	PathLearn                bool
	PathAttempted, PathBase  int
	PathAmbiguous            bool
	AdaptiveSuccessCandidate bool
	AdaptiveFailure          bool
}

// Assess produces side-effect-free directions. The caller applies guard and
// feedback transitions under the existing live device ownership rules.
func Assess(r SendResult) Outcome {
	accepted := r.Err == nil && r.Submitted
	networkFailure := r.Err != nil && morph.IsNetworkSendFailure(r.Err)
	tooLarge := r.Err != nil && morph.IsMessageTooLarge(r.Err)
	o := Outcome{
		CountAccepted:            r.HasData && accepted,
		ObserveLocalAccepted:     r.HasData && accepted,
		ObserveLocalFailure:      r.HasData && networkFailure,
		AdaptiveSuccessCandidate: r.HasData && accepted && r.MorphEnabled && r.AdaptiveEnabled,
		AdaptiveFailure:          r.MorphEnabled && r.AdaptiveEnabled && networkFailure,
	}
	if r.SafetyEnabled {
		if accepted {
			o.GuardSuccess = true
		} else if tooLarge {
			if morph.OversizePaddingAttributable(r.Evidence) {
				o.GuardFailure = true
				o.GuardReason = morph.SafetyDatagramTooLarge
				if r.MorphEnabled && r.PathEnabled {
					o.GuardReason = morph.SafetyUnverifiedPaddedTooLarge
				}
			}
		} else if networkFailure {
			o.GuardFailure = true
			o.GuardReason = morph.SafetyTransientSendFailure
		}
	}
	if tooLarge && r.MorphEnabled && r.PathEnabled {
		o.PathAttempted, o.PathLearn = r.Evidence.LearningCandidate()
		if o.PathLearn {
			o.PathBase = r.Evidence.LargestBase
		} else {
			o.PathAmbiguous = true
		}
	}
	return o
}
