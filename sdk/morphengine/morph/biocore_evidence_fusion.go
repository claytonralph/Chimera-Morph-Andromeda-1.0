// SPDX-License-Identifier: Apache-2.0

// V9.3.2 Evidence Fusion: read-only correlation of ingress-validated evidence.
// This module cannot send traffic, change policies, infer an attack, or prove
// packet delivery from counters. Untrusted hints never become policy evidence.
package chimeramorph

import (
	"errors"
	"math"
	"time"
)

const V932DisagreementWindow = 3 * time.Second

var ErrV932Invalid = errors.New("v9.3.2 invalid evidence-fusion source")

// V932Disposition describes the *available evidence*, not tunnel connectivity.
// DualSidedReporting means local submission and a MAC-verified peer CLAIM have
// both been observed. It does not mean those events concern the same packet.
type V932Disposition uint8

const (
	V932Insufficient V932Disposition = iota
	V932LocalReporting
	V932PeerReporting
	V932DualSidedReporting
	V932Caution
	V932Disagreement
)

type V932Safety uint8

const (
	V932SafetyUnknown V932Safety = iota
	V932SafetyRecovered
	V932SafetyTripped
)

// V932Assessment is a bounded, read-only summary of a 30-second V9.3 window.
// None of its fields are authorization signals for live network actuators.
type V932Assessment struct {
	Scope        V93Scope
	AssessedAt   time.Time
	Disposition  V932Disposition
	Safety       V932Safety
	RecentEvents int
	// Validated receive activity is local evidence, not proof of remote delivery.
	LocalReceivePresent bool
	LocalReceiveBatches uint64
	LocalReceivePackets uint64
	UntrustedHints      int
	LocalAccepted       bool
	LocalError          bool
	SizeConcern         bool
	PeerClaimPresent    bool
	PeerClaimSequence   uint64
	PeerClaimedBytes    uint64 // peer-reported, not verified delivered bytes
	SafetyDisagreement  bool
}

type V932Fusion struct{ hub *V93Hub }

func NewV932Fusion(hub *V93Hub) (*V932Fusion, error) {
	if hub == nil || hub.scope.Epoch == 0 || hub.scope.Network == (V75NetworkID{}) {
		return nil, ErrV932Invalid
	}
	return &V932Fusion{hub: hub}, nil
}

// Evaluate only reads the trusted ingress ledger. The collector itself assigns
// provenance, and its Snapshot() filters stale records and rejects clock rewind.
// Missing peer feedback does not imply loss or censorship. A MAC authenticates
// the report's origin, not the accuracy of its counters or end-to-end delivery.
func (f *V932Fusion) Evaluate() (V932Assessment, error) {
	if f == nil || f.hub == nil {
		return V932Assessment{}, ErrV932Invalid
	}
	snapshot, err := f.hub.Snapshot()
	if err != nil {
		return V932Assessment{}, err
	}
	return v932AssessSnapshot(snapshot), nil
}

// v932AssessSnapshot reads no clocks and consumes one immutable ingress view.
// The V10 coordinator must use the same view for its evidence fingerprint.
func v932AssessSnapshot(snapshot V93Snapshot) V932Assessment {
	result := V932Assessment{Scope: snapshot.Scope, AssessedAt: snapshot.CapturedAt, RecentEvents: len(snapshot.Observations)}
	var latestSocket V93Observation
	var haveSocket bool
	var safety [3]V93Observation // guard, feedback, reflex: latest per source
	var hasSafety [3]bool
	for _, e := range snapshot.Observations {
		// The runtime observer deliberately writes LOCAL monitor events only.
		// Never promote them into LocalAccepted (socket SEND) or authenticated
		// peer-delivery evidence. The normal disposition remains insufficient
		// for a remote delivery claim when these are the sole observations.
		if e.Sensor == V93Feedback && e.Signal == V93LocalHealthSample && e.Provenance == V93LocalMonitor {
			result.LocalReceivePresent = true
			if result.LocalReceiveBatches < math.MaxUint64 {
				result.LocalReceiveBatches++
			}
			if math.MaxUint64-result.LocalReceivePackets >= e.Value {
				result.LocalReceivePackets += e.Value
			} else {
				result.LocalReceivePackets = math.MaxUint64
			}
		}
		switch e.Sensor {
		case V93NetworkHint:
			if e.Provenance == V93UntrustedNetwork && e.Signal == V93NetworkSizeHint {
				result.UntrustedHints++
			}
		case V93Socket:
			if e.Provenance == V93KernelLocal && (!haveSocket || !e.ObservedAt.Before(latestSocket.ObservedAt)) {
				latestSocket, haveSocket = e, true
			}
		case V93Path:
			if e.Provenance == V93LocalMonitor && e.Signal == V93SizeError {
				result.SizeConcern = true
			}
		case V93PeerFeedback:
			if e.Provenance == V93AuthenticatedPeer && e.Signal == V93PeerDeliveryClaim {
				result.PeerClaimPresent = true
				result.PeerClaimSequence = e.Sequence
				result.PeerClaimedBytes = e.Value
			}
		}
		if e.Provenance != V93LocalMonitor {
			continue
		}
		var index int
		switch e.Sensor {
		case V93Guard:
			index = 0
		case V93Feedback:
			index = 1
		case V93Reflex:
			index = 2
		default:
			continue
		}
		if e.Signal != V93SafetyTrip && e.Signal != V93SafetyRecovered {
			continue
		}
		if !hasSafety[index] || !e.ObservedAt.Before(safety[index].ObservedAt) {
			safety[index], hasSafety[index] = e, true
		}
	}
	if haveSocket {
		result.LocalAccepted = latestSocket.Signal == V93SendAccepted
		result.LocalError = latestSocket.Signal == V93SendFailed || latestSocket.Signal == V93SizeError
		if latestSocket.Signal == V93SizeError {
			result.SizeConcern = true
		}
	}
	// A trip reported by any active local monitor is treated as caution. A
	// near-simultaneous, contradictory report is labeled disagreement rather
	// than arbitrarily choosing the later report from another sensor.
	var seenTrip, seenRecovered bool
	for i, a := range safety {
		if !hasSafety[i] {
			continue
		}
		if a.Signal == V93SafetyTrip {
			seenTrip = true
		} else {
			seenRecovered = true
		}
		for j := i + 1; j < len(safety); j++ {
			if !hasSafety[j] || a.Signal == safety[j].Signal {
				continue
			}
			gap := a.ObservedAt.Sub(safety[j].ObservedAt)
			if gap < 0 {
				gap = -gap
			}
			if gap <= V932DisagreementWindow {
				result.SafetyDisagreement = true
			}
		}
	}
	if seenTrip {
		result.Safety = V932SafetyTripped
	} else if seenRecovered {
		result.Safety = V932SafetyRecovered
	}
	switch {
	case result.SafetyDisagreement:
		result.Disposition = V932Disagreement
	case result.Safety == V932SafetyTripped || result.LocalError || result.SizeConcern:
		result.Disposition = V932Caution
	case result.LocalAccepted && result.PeerClaimPresent:
		result.Disposition = V932DualSidedReporting
	case result.PeerClaimPresent:
		result.Disposition = V932PeerReporting
	case result.LocalAccepted:
		result.Disposition = V932LocalReporting
	default:
		result.Disposition = V932Insufficient
	}
	return result
}
