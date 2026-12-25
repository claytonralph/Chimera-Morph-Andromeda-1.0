// SPDX-License-Identifier: Apache-2.0

// V11.25: bounded event-triggered, non-actuating local research journal.
package chimeramorph

import (
	"math"
	"sync"
	"time"
)

const (
	V1125MinEvaluationInterval = 250 * time.Millisecond
	V1125MaxEvidenceAge        = 5 * time.Second
)

// V1125Event is an immutable in-process result derived from locally
// instrumented activity. There are no network-origin authority or receipt
// fields and no callback or actuator in the journal.
type V1125Event struct {
	ConfigGeneration              uint64
	Kind                          V102Kind
	BeforeObserver, AfterObserver V1010RuntimeStats
	BeforeSurvival, AfterSurvival V102LiveReadout
	BeforeMemory, AfterMemory     V103MemoryReadout
	Fusion                        V1011FusedReadout
	Cognitive                     V1012CognitiveReadout
	Safety                        V107SafetyReadout
	GuardStable                   bool
	GenomeExecution               V1130GenomeReadout
}

type V1125Readout struct {
	Active                          bool
	State                           string
	Reason                          string
	Recommendation                  string
	Evaluated                       uint64
	Coalesced                       uint64
	ConfigGeneration                uint64
	ObserverEpoch, ObserverSequence uint64
	SurvivalEpoch, SurvivalSequence uint64
	MemoryRevision                  uint64
	AgeMilliseconds                 int64
	LiveAuthority                   string
	GenomeExecution                 V1130GenomeReadout
}

// V1125Journal is per-peer and has a single reservation. A coalesced event
// does not overwrite accepted evidence or create an unbounded work queue.
// There are no background goroutines, network sends, profile setters, or
// persisted identifiers. Clock values are monotonic in production.
type V1125Journal struct {
	mu              sync.Mutex
	busy            bool
	reservation     uint64 // strictly increasing owner token; 0 is never valid
	nextReservation uint64
	lastAttempt     time.Time
	lastRecord      time.Time
	result          V1125Readout
	// highWater is deliberately independent of result: rejected or stale
	// observations must never reduce the last structurally admitted marker.
	highWater        v1128HighWater
	count, coalesced uint64
}

// An accepted local observation provides ordering evidence, not permission to
// alter transport. A higher configuration generation starts a fresh epoch.
type v1128HighWater struct {
	valid                            bool
	configGeneration, observerEpoch  uint64
	observerSequence, survivalEpoch  uint64
	survivalSequence, memoryRevision uint64
}

// Reserve grants a unique owner token; a previous worker cannot complete or abort a newer one.
func (j *V1125Journal) Reserve(now time.Time) uint64 {
	if j == nil || now.IsZero() {
		return 0
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.nextReservation == math.MaxUint64 || j.busy || (!j.lastAttempt.IsZero() && !now.Before(j.lastAttempt) && now.Sub(j.lastAttempt) < V1125MinEvaluationInterval) {
		if j.coalesced < math.MaxUint64 {
			j.coalesced++
		}
		return 0
	}
	// If the wall/monotonic clock regresses, abstain until a valid interval.
	if !j.lastAttempt.IsZero() && now.Before(j.lastAttempt) {
		return 0
	}
	j.nextReservation++
	j.reservation = j.nextReservation
	j.busy, j.lastAttempt = true, now
	return j.reservation
}

// FinishOwned accepts results only from the current reservation holder.
// An old worker cannot finalize a subsequent event, even after its own completion.
func (j *V1125Journal) FinishOwned(token uint64, in V1125Event, now time.Time) {
	j.finishWithToken(token, in, now)
}

// Finish always frees the reservation, including when evidence is invalid.
// A mixed-generation event is recorded as caution, never an authorization.
func (j *V1125Journal) finishWithToken(token uint64, in V1125Event, now time.Time) {
	if j == nil {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.busy || token == 0 || token != j.reservation {
		return
	}
	defer func() { j.busy = false; j.reservation = 0 }()
	out := V1125Readout{Active: true, State: "abstain", Reason: "insufficient_local_evidence", Recommendation: "none", ConfigGeneration: in.ConfigGeneration, LiveAuthority: "none", AgeMilliseconds: 0}
	out.ObserverEpoch, out.ObserverSequence = in.AfterObserver.Epoch, in.AfterObserver.Sequence
	out.SurvivalEpoch, out.SurvivalSequence = in.AfterSurvival.Epoch, in.AfterSurvival.Sequence
	out.MemoryRevision = in.AfterMemory.Revision
	if j.count < math.MaxUint64 {
		j.count++
	}
	out.Evaluated, out.Coalesced = j.count, j.coalesced
	out.GenomeExecution = in.GenomeExecution
	switch {
	case now.Before(j.lastAttempt) || now.Sub(j.lastAttempt) > V1125MaxEvidenceAge:
		out.State, out.Reason = "caution", "evaluation_clock_invalid_or_stale"
	case in.Kind != V102AuthenticatedIncoming && in.Kind != V102LocalSendAccepted && in.Kind != V102LocalSendError:
		out.State, out.Reason = "blocked", "invalid_local_event_kind"
	case !in.BeforeObserver.Enabled || !in.AfterObserver.Enabled || !in.Fusion.Enabled || !in.Cognitive.Enabled || !in.BeforeSurvival.Active || !in.AfterSurvival.Active || !in.BeforeMemory.Active || !in.AfterMemory.Active || !in.Safety.Active:
		out.State, out.Reason = "blocked", "missing_live_stage"
	case in.BeforeMemory.RevisionExhausted || in.AfterMemory.RevisionExhausted:
		out.State, out.Reason = "blocked", "memory_revision_exhausted"
	case in.AfterSurvival.Sequence == 0 || in.AfterSurvival.Epoch == 0 || in.AfterObserver.Epoch == 0:
		out.State, out.Reason = "blocked", "missing_event_sequence"
	case in.BeforeObserver.Epoch != in.AfterObserver.Epoch || in.BeforeObserver.Sequence != in.AfterObserver.Sequence || in.BeforeSurvival.Epoch != in.AfterSurvival.Epoch || in.BeforeSurvival.Sequence != in.AfterSurvival.Sequence || in.BeforeMemory.Revision != in.AfterMemory.Revision || !in.GuardStable:
		out.State, out.Reason = "caution", "non_atomic_observation_changed"
	case in.ConfigGeneration == 0:
		out.State, out.Reason = "blocked", "invalid_configuration_generation"
	case j.highWater.valid && in.ConfigGeneration < j.highWater.configGeneration:
		out.State, out.Reason = "blocked", "configuration_generation_regression"
	case j.highWater.valid && in.ConfigGeneration == j.highWater.configGeneration &&
		in.AfterSurvival.Epoch == j.highWater.survivalEpoch && in.AfterSurvival.Sequence <= j.highWater.survivalSequence:
		out.State, out.Reason = "blocked", "duplicate_or_out_of_order_event"
	case j.highWater.valid && in.ConfigGeneration == j.highWater.configGeneration &&
		(in.AfterObserver.Epoch < j.highWater.observerEpoch || in.AfterSurvival.Epoch < j.highWater.survivalEpoch ||
			(in.AfterObserver.Epoch == j.highWater.observerEpoch && in.AfterObserver.Sequence < j.highWater.observerSequence) ||
			in.AfterMemory.Revision < j.highWater.memoryRevision):
		out.State, out.Reason = "blocked", "generation_or_revision_regression"
	case in.Safety.LiveAuthority != "none" || in.Safety.AdaptationAuthorized || in.Safety.ReconnectAuthorized || in.Safety.PeerDeliveryVerified || in.Cognitive.Advice.LiveAuthority != "none":
		out.State, out.Reason = "blocked", "unexpected_live_authority_or_receipt"
	case in.Safety.State == "blocked":
		out.State, out.Reason = "blocked", "safety_stage_blocked"
		j.advanceV1128HighWater(in)
	case in.Safety.State == "caution":
		out.State, out.Reason = "caution", "safety_stage_caution"
		j.advanceV1128HighWater(in)
	case in.Safety.State == "shadow_review_only" && in.Safety.StudyOnly:
		out.State, out.Reason, out.Recommendation = "shadow_review_only", "local_evidence_only", "review_offline_paired_studies"
		j.advanceV1128HighWater(in)
	default:
		out.State, out.Reason = "abstain", "independent_peer_receipts_missing"
		j.advanceV1128HighWater(in)
	}
	// A rejected or inconsistent journal record must not advertise the
	// genome stage from a mixed/invalid observer generation as current.
	if out.State == "blocked" || out.State == "caution" {
		out.GenomeExecution = V1130GenomeReadout{State: "blocked", Reason: "journal_evidence_not_admitted", LiveAuthority: "none"}
	}
	j.result = out
	j.lastRecord = now
}

// advanceV1128HighWater is only called for structurally coherent, ordered
// local samples with no surprise authority claims. Caller holds j.mu.
func (j *V1125Journal) advanceV1128HighWater(in V1125Event) {
	j.highWater = v1128HighWater{
		valid: true, configGeneration: in.ConfigGeneration,
		observerEpoch: in.AfterObserver.Epoch, observerSequence: in.AfterObserver.Sequence,
		survivalEpoch: in.AfterSurvival.Epoch, survivalSequence: in.AfterSurvival.Sequence,
		memoryRevision: in.AfterMemory.Revision,
	}
}

// AbortOwned aborts only the matching reservation; delayed previous-worker
// cleanup cannot mark a newer evaluation as failed.
func (j *V1125Journal) AbortOwned(token uint64, now time.Time, reason string) {
	j.abortWithToken(token, now, reason)
}

// AbortOwned completes a reserved evaluation that did not call FinishOwned.
// It never advances the accepted event high-water marker. A worker panic or
// shutdown-related interruption must not leave previous advice visible.
func (j *V1125Journal) abortWithToken(token uint64, now time.Time, reason string) {
	if j == nil {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.busy || token == 0 || token != j.reservation {
		return
	}
	// Only fixed internal reasons are passed by the dispatcher. Keep the
	// output non-actuating even if the task exits before producing evidence.
	if reason != "research_worker_panic" && reason != "research_worker_incomplete" && reason != "configuration_changed_before_assessment" {
		reason = "research_worker_incomplete"
	}
	if j.count < math.MaxUint64 {
		j.count++
	}
	j.result = V1125Readout{
		Active: true, State: "blocked", Reason: reason, Recommendation: "none",
		Evaluated: j.count, Coalesced: j.coalesced, LiveAuthority: "none",
		AgeMilliseconds: 0,
		GenomeExecution: V1130GenomeReadout{State: "blocked", Reason: reason, LiveAuthority: "none"},
	}
	j.lastRecord = now
	j.busy = false
	j.reservation = 0
}

// Read never assesses a new event. It checks freshness and version alignment
// against independently sampled CURRENT counters. These samples still cannot
// prove a transactional snapshot across the modules.
func (j *V1125Journal) Read(now time.Time, enabled bool, configGeneration uint64, observer V1010RuntimeStats, survival V102LiveReadout, memory V103MemoryReadout) V1125Readout {
	out := V1125Readout{State: "disabled", Reason: "operator_or_prerequisite_off", Recommendation: "none", LiveAuthority: "none", AgeMilliseconds: -1}
	if j == nil || !enabled {
		return out
	}
	out.Active = true
	out.State, out.Reason = "abstain", "awaiting_local_event"
	out.GenomeExecution = V1130GenomeReadout{State: "not_evaluated", Reason: "awaiting_research_event", LiveAuthority: "none"}
	j.mu.Lock()
	defer j.mu.Unlock()
	out.Evaluated, out.Coalesced = j.count, j.coalesced
	// While an asynchronous assessment is running, do not expose an older
	// positive recommendation as current evidence.
	if j.busy {
		out.State, out.Reason = "abstain", "evaluation_in_progress"
		return out
	}
	if !j.result.Active {
		return out
	}
	out = j.result
	out.Evaluated, out.Coalesced = j.count, j.coalesced
	if now.Before(j.lastRecord) || now.Sub(j.lastRecord) > V1125MaxEvidenceAge {
		out.State, out.Reason, out.Recommendation = "caution", "event_evidence_expired", "none"
		out.AgeMilliseconds = -1
		out.GenomeExecution = V1130GenomeReadout{State: "caution", Reason: "event_evidence_expired", LiveAuthority: "none"}
		return out
	}
	out.AgeMilliseconds = now.Sub(j.lastRecord).Milliseconds()
	// A failed worker has no trustworthy upstream snapshot to compare.
	// Preserve its blocked diagnostic until expiry, never an approval.
	if out.State == "blocked" && (out.Reason == "research_worker_panic" ||
		out.Reason == "research_worker_incomplete" ||
		out.Reason == "configuration_changed_before_assessment") {
		return out
	}
	switch {
	case !observer.Enabled || !survival.Active || !memory.Active || memory.RevisionExhausted:
		out.State, out.Reason = "blocked", "current_upstream_stage_missing"
	case configGeneration != out.ConfigGeneration:
		out.State, out.Reason = "caution", "configuration_changed_since_event"
	case observer.Epoch != out.ObserverEpoch || survival.Epoch != out.SurvivalEpoch:
		out.State, out.Reason = "caution", "upstream_epoch_changed"
	case observer.Sequence != out.ObserverSequence || survival.Sequence != out.SurvivalSequence || memory.Revision != out.MemoryRevision:
		out.State, out.Reason = "caution", "newer_evidence_not_assessed"
	default:
		return out
	}
	out.Recommendation = "none"
	out.GenomeExecution = V1130GenomeReadout{State: "caution", Reason: "upstream_evidence_changed", LiveAuthority: "none"}
	return out
}
