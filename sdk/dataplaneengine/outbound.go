// SPDX-License-Identifier: Apache-2.0

// Package dataplaneengine owns Chimera send/receive control flow and observation
// decisions. Only the device adapter holds sockets, queues, Noise keys and TUN.
package dataplaneengine

import (
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/dataplaneengine/sendpolicy"
	morph "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine/morph"
)

// OutboundBatch is the independent Core-owned packet-metadata ledger. The
// device supplies only immutable sizes and keepalive flags, never key material.
type OutboundBatch struct{ stats sendpolicy.Batch }

func NewOutboundBatch() OutboundBatch { return OutboundBatch{stats: sendpolicy.NewBatch()} }
func (b *OutboundBatch) Add(keepalive bool, innerBytes, sealedBytes, optionalPadding int) {
	b.stats.Add(keepalive, innerBytes, sealedBytes, optionalPadding)
}
func (b OutboundBatch) HasData() bool { return b.stats.HasData }

// OutboundPlan combines whole-batch scheduling, epoch-fenced timing and local
// submission evidence. Keepalives and handshake packets are never paced.
// It is scoped to a single sequential sender iteration; do not cache it.
type OutboundPlan struct {
	batch          sendpolicy.Batch
	Paced          bool
	TimingEpoch    uint64
	RequestedDelay time.Duration
}

// PlanOutbound evaluates all Chimera-specific scheduling conditions before the
// device writes any encrypted datagrams. It never performs physical sleeping.
func PlanOutbound(batch OutboundBatch, config *morph.DeviceConfig, peer *morph.PeerRuntime, enqueuedAt, now time.Time, sample func() uint32) OutboundPlan {
	p := OutboundPlan{batch: batch.stats}
	p.Paced = sendpolicy.ScheduleEligible(batch.stats, config.Enabled.Load(), config.TimingEnabled.Load(), config.V61Scheduler.Load())
	if p.Paced && config.V6SafetyGuard.Load() && !peer.SafetyGuard.PacingAllowed(now) {
		p.Paced = false
	}
	if p.Paced {
		requested, epoch := peer.Timing.PlanWithEpoch(now, config.TimingJitterUS.Load(), config.TimingGapUS.Load(), sample())
		p.TimingEpoch = epoch
		p.RequestedDelay = morph.BoundQueueDelay(enqueuedAt, now, requested)
	}
	return p
}

// ApplyPacing owns the final pacing policy, including the safety and min-sleep
// gates. The adapter retains only the actual OS sleep and its running status.
func (p OutboundPlan) ApplyPacing(config *morph.DeviceConfig, peer *morph.PeerRuntime, running func() bool, sleep func(time.Duration)) {
	if !p.Paced || p.RequestedDelay <= 0 || !running() || !config.Enabled.Load() || !config.TimingEnabled.Load() {
		return
	}
	delay, skipped := morph.SelectTimingSleep(p.RequestedDelay, config.TimingMinSleepUS.Load())
	if skipped {
		peer.Timing.RecordShortSkip()
	} else if delay > 0 {
		if morph.PrecisionSpinEligible(delay, config.TimingPrecisionSpinUS.Load()) {
			peer.Timing.RecordPrecisionSpin(morph.PrecisionSpinWait(delay))
		} else {
			start := time.Now()
			sleep(delay)
			peer.Timing.RecordMeasuredDelay(delay, time.Since(start))
		}
	}
}

// Submission captures local socket progress, not delivery to the remote peer.
// IndexedFirstUnsent may be trusted only when IndexedError was set by Bind.
type Submission struct {
	Submitted           bool
	Err                 error
	IndexedError        bool
	FirstUnsent         int
	FailedPacketBytes   int
	FailedPacketPadding int
	PacketCount         int
}

// ObserveSubmission owns all ordinary post-send Chimera telemetry, guards,
// optional-path learning, and adaptation policy. Device logging and protocol
// timers remain in the adapter. It deliberately does not infer censorship,
// packet loss or successful remote delivery from a UDP send result.
func (p OutboundPlan) ObserveSubmission(config *morph.DeviceConfig, peer *morph.PeerRuntime, state contracts.InnerTrafficEvidence, report Submission, observerActive bool, observe func(morph.V102Kind)) sendpolicy.Outcome {
	now := time.Now()
	if p.Paced {
		peer.Timing.RecordAttemptForEpoch(now, p.TimingEpoch)
	}
	evidence := p.batch.Evidence
	if report.Err != nil {
		evidence = sendpolicy.FailingEvidence(report.IndexedError, report.FirstUnsent, report.PacketCount, report.FailedPacketBytes, report.FailedPacketPadding)
	}
	outcome := sendpolicy.Assess(sendpolicy.SendResult{
		HasData: p.batch.HasData, Submitted: report.Submitted, Err: report.Err,
		MorphEnabled: config.Enabled.Load(), AdaptiveEnabled: config.Adaptive.Load(),
		SafetyEnabled: config.V6SafetyGuard.Load(), PathEnabled: config.PathIntelligence.Load(),
		Evidence: evidence,
	})
	if outcome.CountAccepted {
		state.SubmittedInner(time.Now().UnixNano())
	}
	if p.batch.HasData && observerActive && peer.V1010 != nil {
		if outcome.ObserveLocalAccepted {
			peer.V1010.ObserveVerifiedLocalSend(true)
			if observe != nil {
				observe(morph.V102LocalSendAccepted)
			}
		} else if outcome.ObserveLocalFailure {
			peer.V1010.ObserveVerifiedLocalSend(false)
			if observe != nil {
				observe(morph.V102LocalSendError)
			}
		}
	}
	if outcome.GuardSuccess {
		peer.SafetyGuard.ObserveSuccess(time.Now())
	}
	if outcome.GuardFailure {
		peer.SafetyGuard.ObserveFailure(time.Now(), outcome.GuardReason)
	}
	if outcome.AdaptiveSuccessCandidate && (!config.V6SafetyGuard.Load() || peer.SafetyGuard.Allowed(time.Now())) {
		peer.Feedback.Observe(time.Now(), morph.SignalLocalSubmission)
	}
	if report.Err != nil {
		if outcome.PathLearn {
			peer.Path.ObserveTooLargeWithFloorAt(time.Now(), outcome.PathAttempted, outcome.PathBase)
		} else if outcome.PathAmbiguous {
			peer.Path.ObserveAmbiguousOversize()
		}
		if outcome.AdaptiveFailure {
			peer.Feedback.Observe(time.Now(), morph.SignalLocalSendFailure)
		}
	}
	return outcome
}
