// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import "time"

// PaddingRequest is the independent adapter boundary for one outgoing
// authenticated data packet. PacketSize already includes upstream framing and
// padding; InnerSize is the original IP packet length. Neither size is a
// ciphertext classifier input. Min/MaxMessageSize come from the tunnel engine.
type PaddingRequest struct {
	PacketSize     int
	TunnelMTU      int
	InnerSize      int
	MinMessageSize int
	MaxMessageSize int
}

// EffectiveShapingProfile implements the sender-only V7 bounded policy. It
// does not negotiate a profile or control underlying tunnel encryption.
func (r *PeerRuntime) EffectiveShapingProfile(config *DeviceConfig) ShapingProfile {
	configured := ShapingProfile(config.V64ShapingProfile.Load())
	// Preserve invalid profiles at the admission boundary: the scheduler
	// rejects them rather than allowing Living Policy to grant padding.
	if !ValidShapingProfile(uint32(configured)) ||
		!config.V70LivingPolicy.Load() ||
		!config.Enabled.Load() ||
		!config.V61Scheduler.Load() ||
		!config.Adaptive.Load() {
		return configured
	}
	return BoundedProfileV70(configured, r.Feedback.Level())
}

// SelectPadding owns the Morph/Genome packet-policy decision outside the
// inherited device package. Its only nondeterministic inputs are the local
// clock and a caller-supplied sampler. The sampler is NOT for cryptography.
// It is invoked in the same branches and order as the prior device policy.
// A denied or unavailable optional padding decision never drops real traffic.
func (r *PeerRuntime) SelectPadding(config *DeviceConfig, request PaddingRequest, sample func() uint32) (int, Profile) {
	// Core is the final policy authority, even when a future transport calls
	// this boundary without the legacy device adapter's opt-in/keepalive
	// filters. A rejected request must not consume randomness, advance a
	// shaping epoch, classify traffic, or reserve Genome budget.
	if r == nil || config == nil || sample == nil || !config.Enabled.Load() ||
		request.InnerSize <= 0 || request.InnerSize > request.PacketSize ||
		request.TunnelMTU <= 0 || request.MinMessageSize <= 0 ||
		request.MaxMessageSize < request.MinMessageSize ||
		request.PacketSize < request.MinMessageSize ||
		request.PacketSize > request.MaxMessageSize {
		return 0, ProfileSparse
	}
	if config.V6SafetyGuard.Load() && !r.SafetyGuard.Allowed(time.Now()) {
		return 0, ProfileSparse
	}
	profile := ProfileSparse
	genomeCap := 0
	genomeMode := config.Genome.Load()
	now := time.Now()
	if genomeMode {
		var ready bool
		profile, genomeCap, ready = r.Genome.Next(now)
		if !ready {
			return 0, profile
		}
	} else {
		profile = r.Controller.Next(now, sample())
	}
	if request.TunnelMTU <= 0 {
		return 0, profile
	}
	wireLimit := WirePayloadLimit(
		request.TunnelMTU, int(config.OuterPathMTU.Load()),
		request.MinMessageSize, request.MaxMessageSize,
	)
	wireLimit = ApplyApprovedOuterMTU(wireLimit, int(config.PathApprovedOuterMTU.Load()))
	if config.PathIntelligence.Load() {
		wireLimit = r.Path.Clamp(wireLimit)
	}
	maximum := int(config.MaxPadding.Load())
	if config.Adaptive.Load() {
		maximum = EffectivePaddingCap(maximum, r.Feedback.Level())
	}
	if config.V61Scheduler.Load() {
		maximum = ShapingPaddingCapV64(
			maximum, request.InnerSize, config.V62BulkHeadroom.Load(),
			r.EffectiveShapingProfile(config),
		)
	}
	if genomeMode {
		random := sample()
		extra := 0
		if config.Behavioral.Load() {
			state := r.Behavior.Observe(now, request.InnerSize)
			if config.GenomePolicyV2.Load() != PolicyLegacy {
				extra = SelectBehavioralPaddingV2(
					request.PacketSize, wireLimit, request.MaxMessageSize,
					maximum, genomeCap, state, random,
					r.Genome.PaddingPolicyWeights(state),
				)
			} else {
				extra = SelectBehavioralPadding(
					request.PacketSize, wireLimit, request.MaxMessageSize,
					maximum, genomeCap, state, random,
				)
			}
		} else {
			extra = SelectGenomePadding(
				request.PacketSize, wireLimit, request.MaxMessageSize,
				maximum, genomeCap, random,
			)
		}
		// Reserve the budget even when it returns zero: spending occurs here,
		// not in the upstream send loop. Never delay or drop real packets.
		extra = r.GenomeBudget.ReserveDevicePolicies(now, extra,
			&config.GenomeHourlyBudget, &config.GenomeTokenCapacity,
			&config.GenomeTokenRefill)
		return extra, profile
	}
	extra := SelectLivePadding(
		request.PacketSize, wireLimit, request.MaxMessageSize,
		maximum, profile, sample(),
	)
	return extra, profile
}
