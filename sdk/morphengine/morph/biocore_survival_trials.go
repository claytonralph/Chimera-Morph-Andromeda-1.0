// SPDX-License-Identifier: Apache-2.0

// V8.9 THE SURVIVAL TRIALS: bounded, deterministic, in-memory fault evidence.
// Offline test instrumentation only. No sockets, packet injection, device
// mutation, autonomous recovery, or permission to affect a live tunnel.
package chimeramorph

import (
	"errors"
	"sync"
)

const (
	V89MaxSteps                    uint32 = 4096
	V89MaxElapsedMillis            uint64 = 3600000
	V89MaxBytesPerStep             uint32 = 100000000
	V89CleanEvidenceRequired       uint8  = 3
	V89MinRecoveryDeliveryPermille uint64 = 900
	V89MinRecoveryOfferedBytes     uint32 = 1000
)

var ErrV89Rejected = errors.New("biocore v89 rejected untrusted or inconsistent trial evidence")

type V89Fault uint8

const (
	V89NoFault V89Fault = iota
	V89PacketLoss
	V89Outage
	V89PMTUChange
	V89Reordering
	V89Roaming
	V89SendError
)

type V89State uint8

const (
	V89Unverified V89State = iota
	V89Degraded
	V89Recovering
	V89ObservedHealthy
	V89Stopped
)

// V89Step is a local, *supplied* fault-injection sample. The peer receipt must
// be independently verified by the caller. The booleans themselves provide
// NO authentication or proof of network delivery. This is not live telemetry.
// Counts refer to one sequence/window, and do not include prior retransmits.
type V89Step struct {
	Sequence              uint64
	ElapsedMillis         uint64
	Fault                 V89Fault
	OfferedBytes          uint32
	LocalAcceptedBytes    uint32
	PeerConfirmedBytes    uint32
	LocalEvidenceVerified bool
	PeerReceiptVerified   bool
}

type V89Snapshot struct {
	State              V89State
	Reason             string
	Samples            uint32
	LastSequence       uint64
	Faults             uint32
	CleanStreak        uint8
	OfferedBytes       uint64
	LocalAcceptedBytes uint64
	PeerConfirmedBytes uint64
	LiveAuthority      string
}

// V89SurvivalTrial keeps summary counters, not raw traffic or identifiers.
// One fixed epoch/network scope, no reset or new run after Stop.
// Operation is fail-closed at the sequence/time/step bounds.
type V89SurvivalTrial struct {
	mu          sync.Mutex
	owner       *V100Coordinator // research-only exclusive study claim
	network     V75NetworkID
	epoch       uint64
	snapshot    V89Snapshot
	lastElapsed uint64
	started     bool
}

func NewV89SurvivalTrial(network V75NetworkID, epoch uint64) (*V89SurvivalTrial, error) {
	if network == (V75NetworkID{}) || epoch == 0 {
		return nil, ErrV89Rejected
	}
	return &V89SurvivalTrial{network: network, epoch: epoch,
		snapshot: V89Snapshot{State: V89Unverified, Reason: "awaiting_verified_peer_evidence", LiveAuthority: "none"}}, nil
}

func (t *V89SurvivalTrial) Snapshot() V89Snapshot {
	if t == nil {
		return V89Snapshot{State: V89Stopped, Reason: "invalid_trial", LiveAuthority: "none"}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.snapshot
}

// Record makes *observational* classifications only. A locally accepted send
// is never equated with peer delivery. A fault or missing verified receipt
// degrades the simulated run, requiring three consecutive clean observations
// to restore its observed-healthy classification. Authority loss is terminal.
func (t *V89SurvivalTrial) Record(a V73Authority, step V89Step) (V89Snapshot, error) {
	if t == nil {
		return V89Snapshot{State: V89Stopped, Reason: "invalid_trial", LiveAuthority: "none"}, ErrV89Rejected
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s := &t.snapshot
	if s.State == V89Stopped {
		return *s, ErrV89Rejected
	}
	if !a.OperatorApproved || !a.Enabled || !a.AuthorizedPeer || !a.PathVerified {
		s.State, s.Reason, s.CleanStreak = V89Stopped, "authority_revoked", 0
		return *s, ErrV89Rejected
	}
	if !step.LocalEvidenceVerified || step.Sequence == 0 || step.Sequence <= s.LastSequence ||
		step.ElapsedMillis > V89MaxElapsedMillis || (t.started && step.ElapsedMillis <= t.lastElapsed) ||
		step.Fault > V89SendError || step.OfferedBytes > V89MaxBytesPerStep ||
		step.LocalAcceptedBytes > step.OfferedBytes ||
		step.PeerConfirmedBytes > step.LocalAcceptedBytes ||
		(step.PeerConfirmedBytes != 0 && !step.PeerReceiptVerified) ||
		(step.Fault == V89Outage && step.PeerConfirmedBytes != 0) ||
		s.Samples >= V89MaxSteps {
		return *s, ErrV89Rejected
	}
	// All validation precedes mutation, so malformed samples cannot
	// alter the counters, sequence number, or recovery state.
	t.started = true
	t.lastElapsed = step.ElapsedMillis
	s.LastSequence = step.Sequence
	s.Samples++
	s.OfferedBytes += uint64(step.OfferedBytes)
	s.LocalAcceptedBytes += uint64(step.LocalAcceptedBytes)
	s.PeerConfirmedBytes += uint64(step.PeerConfirmedBytes)
	if step.Fault != V89NoFault {
		s.Faults++
	}
	switch {
	case a.GuardActive:
		s.State, s.Reason, s.CleanStreak = V89Degraded, "safety_guard_active", 0
	case step.Fault != V89NoFault:
		s.State, s.Reason, s.CleanStreak = V89Degraded, "injected_network_fault", 0
	case !step.PeerReceiptVerified || step.PeerConfirmedBytes == 0:
		s.State, s.Reason, s.CleanStreak = V89Degraded, "no_verified_peer_receipt", 0
	case step.OfferedBytes < V89MinRecoveryOfferedBytes || uint64(step.PeerConfirmedBytes)*1000 < uint64(step.OfferedBytes)*V89MinRecoveryDeliveryPermille:
		s.State, s.Reason, s.CleanStreak = V89Degraded, "delivery_below_recovery_threshold", 0
	default:
		if s.CleanStreak < V89CleanEvidenceRequired {
			s.CleanStreak++
		}
		if s.CleanStreak == V89CleanEvidenceRequired {
			s.State, s.Reason = V89ObservedHealthy, "three_clean_verified_samples"
		} else {
			s.State, s.Reason = V89Recovering, "collecting_clean_evidence"
		}
	}
	return *s, nil
}

// Stop is always permitted, including after revoked authority or malformed
// evidence. It never initiates rollback or transmits a control message.
func (t *V89SurvivalTrial) Stop() V89Snapshot {
	if t == nil {
		return V89Snapshot{State: V89Stopped, Reason: "invalid_trial", LiveAuthority: "none"}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.snapshot.State != V89Stopped {
		t.snapshot.State = V89Stopped
		t.snapshot.Reason = "operator_stopped"
		t.snapshot.CleanStreak = 0
	}
	t.network = V75NetworkID{}
	t.epoch = 0
	return t.snapshot
}
