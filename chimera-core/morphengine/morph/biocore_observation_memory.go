// SPDX-License-Identifier: Apache-2.0

// BIOCORE V7.5: THE MEMORY. Bounded, ephemeral, advisory observations.
// Standalone offline research: no sockets, disk persistence, policy activation,
// packet modifications, or authority delegated to untrusted telemetry.
package chimeramorph

import (
	"errors"
	"sync"
)

const (
	V75MaxNetworks                     = 64
	V75MaxEventsPerNetwork             = 32
	V75ObservationTTLSeconds    uint64 = 3600
	V75MaxObservationLagSeconds uint64 = 10
)

var ErrV75Rejected = errors.New("biocore memory rejected observation")
var ErrV75ClockRegression = errors.New("biocore memory clock regression")

// V75NetworkID is a precomputed opaque, LOCAL namespace identifier. The caller
// must use an authenticated, keyed, non-reversible derivation, never raw SSIDs,
// IP addresses, device identifiers, or peer identifiers. No identifier is logged.
type V75NetworkID [32]byte
type V75EventID [16]byte

// V75Signal records which independently measured kind of observation was seen.
// The names describe evidence classes; they do not themselves prove censorship.
type V75Signal uint8

const (
	V75LocalSendSuccess     V75Signal = 1
	V75LocalSendError       V75Signal = 2
	V75LocalPathCheck       V75Signal = 3
	V75AuthenticatedPeerAck V75Signal = 4
)

// V75SourceGate must be set by trusted, in-process instrumentation. These
// booleans are NOT cryptographic proofs and MUST NOT be filled from packet data.
type V75SourceGate struct {
	OperatorEnabled              bool
	LocalInstrumentationVerified bool
	PeerSessionAuthenticated     bool
}

// V75Observation is declarative data and has no ability to change a policy.
// Event IDs represent independent events, not arbitrary duplicated counters.
// The source clock is a single monotonic-seconds domain supplied by the caller.
type V75Observation struct {
	Network     V75NetworkID
	Event       V75EventID
	Profile     ShapingProfile
	Signal      V75Signal
	Healthy     bool
	ObservedSec uint64
}

type v75Stamped struct{ observation V75Observation }

// V75EvidenceQuality is an evidence-strength label, never a probability or
// a finding that network censorship has occurred.
type V75EvidenceQuality uint8

const (
	V75Insufficient V75EvidenceQuality = iota
	V75SingleSignal
	V75Corroborated
)

type V75ProfileCounts struct {
	Successes uint16
	Failures  uint16
}

type V75Summary struct {
	Known            bool
	Events           uint16
	DifferentSignals uint8
	EvidenceQuality  V75EvidenceQuality
	LastSeenAgeSec   uint64
	ByProfile        [3]V75ProfileCounts // Legacy, Balanced, Performance only
}

// V75Memory is bounded in process memory: <=64 scopes * 32 observations.
// It has no persistence or background goroutines, and gives no recommendations.
// A memory reset requires explicit local operator authorization.
type V75Memory struct {
	mu           sync.RWMutex
	scopes       map[V75NetworkID][]v75Stamped
	lastWriteSec uint64
	haveWrite    bool
}

func NewV75Memory() *V75Memory {
	return &V75Memory{scopes: make(map[V75NetworkID][]v75Stamped)}
}

func v75ZeroNetwork(x V75NetworkID) bool { return x == V75NetworkID{} }
func v75ZeroEvent(x V75EventID) bool     { return x == V75EventID{} }
func v75Live(now, observed uint64) bool {
	return observed <= now && now-observed < V75ObservationTTLSeconds
}
func v75SourceAllowed(g V75SourceGate, sig V75Signal) bool {
	if !g.OperatorEnabled {
		return false
	}
	switch sig {
	case V75LocalSendSuccess, V75LocalSendError, V75LocalPathCheck:
		return g.LocalInstrumentationVerified
	case V75AuthenticatedPeerAck:
		return g.PeerSessionAuthenticated
	default:
		return false
	}
}
func (m *V75Memory) v75PruneLocked(now uint64) {
	for id, entries := range m.scopes {
		kept := entries[:0]
		for _, e := range entries {
			if v75Live(now, e.observation.ObservedSec) {
				kept = append(kept, e)
			}
		}
		if len(kept) == 0 {
			delete(m.scopes, id)
		} else {
			m.scopes[id] = kept
		}
	}
}

// Record denies stale, future, out-of-order, repeated, unauthorized, or malformed
// observations. Reject full capacity rather than evict other networks on demand.
// No caller-provided score can create artificial confidence.
func (m *V75Memory) Record(g V75SourceGate, e V75Observation, now uint64) error {
	if m == nil || v75ZeroNetwork(e.Network) || v75ZeroEvent(e.Event) ||
		e.Profile > ShapingPerformance || !ValidShapingProfile(uint32(e.Profile)) ||
		!v75SourceAllowed(g, e.Signal) || e.ObservedSec > now ||
		now-e.ObservedSec > V75MaxObservationLagSeconds {
		return ErrV75Rejected
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.haveWrite && now < m.lastWriteSec {
		return ErrV75ClockRegression
	}
	if m.scopes == nil {
		m.scopes = make(map[V75NetworkID][]v75Stamped)
	}
	m.v75PruneLocked(now)
	previous := m.scopes[e.Network]
	if len(previous) == 0 && len(m.scopes) >= V75MaxNetworks {
		return ErrV75Rejected
	}
	for _, old := range previous {
		if old.observation.Event == e.Event {
			return ErrV75Rejected
		}
	}
	if len(previous) > 0 && e.ObservedSec < previous[len(previous)-1].observation.ObservedSec {
		return ErrV75Rejected
	}
	if len(previous) >= V75MaxEventsPerNetwork {
		// Remove oldest, never exceed per-network capacity.
		previous = append(previous[:0], previous[1:]...)
	}
	m.scopes[e.Network] = append(previous, v75Stamped{e})
	m.lastWriteSec = now
	m.haveWrite = true
	return nil
}

// Snapshot is genuinely read-only: it doesn't prune, probe or alter time state.
// Expired evidence is excluded even before an explicit new Record. The 'now'
// argument must share the monotonic time domain used for Record.
func (m *V75Memory) Snapshot(id V75NetworkID, now uint64) (V75Summary, error) {
	if m == nil || v75ZeroNetwork(id) {
		return V75Summary{}, ErrV75Rejected
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.haveWrite && now < m.lastWriteSec {
		return V75Summary{}, ErrV75ClockRegression
	}
	var s V75Summary
	var seen [5]bool
	var youngest uint64
	for _, entry := range m.scopes[id] {
		e := entry.observation
		if !v75Live(now, e.ObservedSec) {
			continue
		}
		s.Events++
		s.Known = true
		if !seen[e.Signal] {
			seen[e.Signal] = true
			s.DifferentSignals++
		}
		counts := &s.ByProfile[e.Profile]
		if e.Healthy {
			counts.Successes++
		} else {
			counts.Failures++
		}
		if e.ObservedSec > youngest {
			youngest = e.ObservedSec
		}
	}
	if s.Known {
		s.LastSeenAgeSec = now - youngest
	}
	switch {
	case s.Events >= 6 && s.DifferentSignals >= 2:
		s.EvidenceQuality = V75Corroborated
	case s.Events >= 2:
		s.EvidenceQuality = V75SingleSignal
	default:
		s.EvidenceQuality = V75Insufficient
	}
	return s, nil
}

// Reset is an authorized local operator action. The network cannot trigger it.
func (m *V75Memory) Reset(operatorAuthorized bool) error {
	if m == nil || !operatorAuthorized {
		return ErrV75Rejected
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.scopes) // Go 1.21+, no secrets or persistent storage
	m.lastWriteSec = 0
	m.haveWrite = false
	return nil
}
