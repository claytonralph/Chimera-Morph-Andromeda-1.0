// SPDX-License-Identifier: Apache-2.0

// V10.3: opt-in, bounded and ephemeral contextual memory for local observations.
// V7.5 stores samples; V9.6 accepts only separately verified V9.5 outcomes.
// No transport actuation, profiles, remote delivery claims, or disk writes.
package chimeramorph

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

const V103SampleIntervalSeconds uint64 = 10

var ErrV103Memory = errors.New("v10.3 contextual memory unavailable")

type V103MemoryReadout struct {
	Active                 bool
	Revision               uint64 // increments on accepted local events and configuration transitions
	RevisionExhausted      bool   // fail closed if monotonic counter saturates
	Samples                uint16
	LocalAccepted          uint16
	LocalErrors            uint16
	InboundSeen            bool
	Trend                  string
	EvidenceQuality        V75EvidenceQuality
	StudyRecords           int
	RemoteDeliveryVerified bool
	Authority              string
}

// V103LiveMemory lives only within one peer, owns a randomized scope, and
// never serializes scope identifiers or packet data. All write methods are
// invoked by trusted in-process observation paths, not peer-provided UAPI.
type V103LiveMemory struct {
	mu          sync.Mutex
	active      bool
	scope       V75NetworkID
	memory      *V75Memory
	historical  *V96Memory
	started     time.Time
	seq         uint64
	revision    uint64
	lastSamples [2]uint64
	sampled     [2]bool
	inboundAt   time.Time
}

func NewV103LiveMemory() (*V103LiveMemory, error) {
	v := &V103LiveMemory{}
	if _, err := rand.Read(v.scope[:]); err != nil {
		return nil, err
	}
	return v, nil
}

// Configure drops all memory on deactivation and starts a new epoch when
// enabled again. A disabled prerequisite must never resurrect old samples.
func (v *V103LiveMemory) Configure(enabled bool) error {
	if v == nil {
		return ErrV103Memory
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.active == enabled {
		return nil
	}
	if v.revision == ^uint64(0) {
		return ErrV103Memory
	}
	v.revision++
	if !enabled {
		if v.historical != nil {
			v.historical.Stop()
		}
		v.memory, v.historical = nil, nil
		v.active, v.seq = false, 0
		v.sampled = [2]bool{}
		v.lastSamples = [2]uint64{}
		v.inboundAt = time.Time{}
		return nil
	}
	scope := V75NetworkID{}
	if _, err := rand.Read(scope[:]); err != nil {
		return err
	}
	historical, err := NewV96Memory(scope)
	if err != nil {
		return err
	}
	v.scope, v.historical = scope, historical
	v.memory = NewV75Memory()
	v.started = time.Now()
	v.seq = 0
	v.sampled = [2]bool{}
	v.lastSamples = [2]uint64{}
	v.inboundAt = time.Time{}
	v.active = true
	return nil
}

// ObserveLocal records only known, locally instrumented send outcomes and
// separately notes authenticated incoming activity. Incoming packets must
// never be entered as V75AuthenticatedPeerAck or a receipt for sent traffic.
func (v *V103LiveMemory) ObserveLocal(kind V102Kind) {
	v.observeAt(kind, time.Now())
}

// observeAt is private; deterministic tests provide a controlled monotonic
// clock. Production calls always use time.Now with its monotonic component.
func (v *V103LiveMemory) observeAt(kind V102Kind, now time.Time) {
	if v == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.active || now.Before(v.started) || v.revision == ^uint64(0) {
		return
	}
	if kind == V102AuthenticatedIncoming {
		v.inboundAt = now
		v.revision++
		return
	}
	var sig V75Signal
	var healthy bool
	var index int
	switch kind {
	case V102LocalSendAccepted:
		sig, healthy, index = V75LocalSendSuccess, true, 0
	case V102LocalSendError:
		sig, healthy, index = V75LocalSendError, false, 1
	default:
		return
	}
	sec := uint64(now.Sub(v.started) / time.Second)
	if v.sampled[index] && (sec < v.lastSamples[index] || sec-v.lastSamples[index] < V103SampleIntervalSeconds) {
		return
	}
	if v.seq == ^uint64(0) {
		return
	}
	var event V75EventID
	binary.BigEndian.PutUint64(event[0:8], v.seq+1)
	// The V7.5 source gate is set only by this trusted local adapter.
	obs := V75Observation{Network: v.scope, Event: event, Profile: ShapingLegacy, Signal: sig, Healthy: healthy, ObservedSec: sec}
	gate := V75SourceGate{OperatorEnabled: true, LocalInstrumentationVerified: true}
	if err := v.memory.Record(gate, obs, sec); err == nil {
		v.seq++
		v.revision++
		v.lastSamples[index], v.sampled[index] = sec, true
	}
}

// Read is a non-actuating snapshot. V9.6 will report zero accepted study
// outcomes until real V9.5 verified experiments are independently imported.
func (v *V103LiveMemory) Read() V103MemoryReadout {
	out := V103MemoryReadout{Trend: "disabled", Authority: "none"}
	if v == nil {
		return out
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	out.Revision, out.RevisionExhausted = v.revision, v.revision == ^uint64(0)
	if !v.active {
		return out
	}
	out.Active, out.Trend = true, "insufficient_local_history"
	now := time.Now()
	sec := uint64(now.Sub(v.started) / time.Second)
	s, err := v.memory.Snapshot(v.scope, sec)
	if err != nil {
		out.Trend = "clock_error"
		return out
	}
	out.Samples, out.EvidenceQuality = s.Events, s.EvidenceQuality
	out.LocalAccepted, out.LocalErrors = s.ByProfile[ShapingLegacy].Successes, s.ByProfile[ShapingLegacy].Failures
	out.InboundSeen = !v.inboundAt.IsZero() && !now.Before(v.inboundAt) && now.Sub(v.inboundAt) < time.Hour
	if v.historical != nil {
		out.StudyRecords = len(v.historical.Snapshot(now))
	}
	switch {
	case out.LocalErrors >= 3:
		out.Trend = "repeated_local_send_errors"
	case out.LocalErrors > 0 && out.LocalAccepted > 0:
		out.Trend = "mixed_local_send_outcomes"
	case out.LocalErrors > 0:
		out.Trend = "limited_local_send_errors"
	case out.LocalAccepted > 0:
		out.Trend = "local_send_acceptance_only"
	case out.InboundSeen:
		out.Trend = "authenticated_incoming_only"
	}
	return out
}
