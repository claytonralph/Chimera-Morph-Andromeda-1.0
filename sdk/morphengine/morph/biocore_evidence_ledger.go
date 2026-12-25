// SPDX-License-Identifier: Apache-2.0

// V9.3 NERVOUS SYSTEM: bounded, read-only, local evidence ledger.
// NO sockets, protocol changes, packet content, or ability to control a tunnel.
// V9.3.1 adds a separate cryptographically authenticated peer adapter.
package chimeramorph

import (
	"errors"
	"sync"
	"time"
)

const (
	V93Capacity                 = 128
	V93MaxNetworkHintsPerWindow = 16
	V93Freshness                = 30 * time.Second
)

var ErrV93Invalid = errors.New("v93 invalid or untrusted observation")
var ErrV93Replay = errors.New("v93 duplicate or out-of-order source sequence")
var ErrV93Quota = errors.New("v93 untrusted-network observation quota")
var ErrV93Clock = errors.New("v93 evidence clock moved backwards")

// Provenance reports the verified ingress path, NOT the cause of a network error.
// In particular, a kernel EMSGSIZE can be caused by unauthenticated ICMP.
// Only a MAC-verifying adapter may claim AuthenticatedPeer provenance.
type V93Provenance uint8

const (
	V93KernelLocal       V93Provenance = 1
	V93LocalMonitor      V93Provenance = 2
	V93UntrustedNetwork  V93Provenance = 3
	V93AuthenticatedPeer V93Provenance = 4 // only the V9.3.1 MAC-verifying adapter
)

type V93Sensor uint8

const (
	V93Socket       V93Sensor = 1
	V93Path         V93Sensor = 2
	V93Guard        V93Sensor = 3
	V93Feedback     V93Sensor = 4
	V93Reflex       V93Sensor = 5
	V93Shadow       V93Sensor = 6
	V93NetworkHint  V93Sensor = 7
	V93PeerFeedback V93Sensor = 8 // only through an authenticated V9.3.1 ingress
)

type V93Signal uint8

const (
	V93SendAccepted         V93Signal = 1
	V93SendFailed           V93Signal = 2
	V93SizeError            V93Signal = 3
	V93SafetyTrip           V93Signal = 4
	V93SafetyRecovered      V93Signal = 5
	V93LocalHealthSample    V93Signal = 6
	V93ShadowRecommendation V93Signal = 7
	V93NetworkSizeHint      V93Signal = 8
	V93PeerDeliveryClaim    V93Signal = 9 // authenticated claim, not proven network truth
)

type V93Confidence uint8

const (
	V93Low    V93Confidence = 1
	V93Medium V93Confidence = 2
)

type V93Scope struct {
	Network V75NetworkID // opaque, keyed local identifier; never a raw address
	Epoch   uint64
}

// Input carries only bounded integer measurement metadata. A caller MUST NOT
// construct a claimed provenance: the trusted in-process ingress assigns it.
// Sequence is assigned by the local collector, never taken from an ICMP packet.
type V93Input struct {
	Scope    V93Scope
	Sequence uint64
	Signal   V93Signal
	Value    uint64
}

type V93Observation struct {
	Sequence   uint64
	Sensor     V93Sensor
	Signal     V93Signal
	Value      uint64
	Provenance V93Provenance
	Confidence V93Confidence // qualitative evidence label, NOT probability
	ObservedAt time.Time
}

type V93Snapshot struct {
	// CapturedAt is the single clock instant used to filter observations.
	// Fusion consumers must use it, not sample the clock a second time.
	CapturedAt time.Time
	// TrustedSequences is the persistent per-collector sequence high-water mark.
	// It survives expiry and ring eviction. Unauthenticated network hints are
	// deliberately excluded so they cannot manufacture new research evidence.
	TrustedSequences [9]uint64
	Scope            V93Scope
	Observations     []V93Observation
	TotalAccepted    uint64
	DroppedUntrusted uint64
}

// V93Hub is a single-scope offline ledger. Source sequence high-water marks
// survive bounded ring eviction and expiry, preventing replay after eviction.
// There are only eight source slots, so replay bookkeeping cannot grow.
type V93Hub struct {
	mu            sync.RWMutex
	owner         *V100Coordinator // research-only exclusive study claim
	scope         V93Scope
	clock         func() time.Time
	lastClock     time.Time
	lastSequence  [9]uint64
	observed      [V93Capacity]V93Observation
	head          int
	count         int
	accepted      uint64
	dropped       uint64
	networkWindow time.Time
	networkCount  uint8
}

func NewV93Hub(scope V93Scope) (*V93Hub, error) {
	return newV93Hub(scope, time.Now)
}
func newV93Hub(scope V93Scope, clock func() time.Time) (*V93Hub, error) {
	if scope.Network == (V75NetworkID{}) || scope.Epoch == 0 || clock == nil {
		return nil, ErrV93Invalid
	}
	return &V93Hub{scope: scope, clock: clock}, nil
}

func v93LocalValid(sensor V93Sensor, signal V93Signal) bool {
	switch sensor {
	case V93Socket:
		return signal == V93SendAccepted || signal == V93SendFailed || signal == V93SizeError
	case V93Path:
		return signal == V93SizeError || signal == V93LocalHealthSample
	case V93Guard:
		return signal == V93SafetyTrip || signal == V93SafetyRecovered
	case V93Feedback, V93Reflex:
		return signal == V93LocalHealthSample || signal == V93SafetyTrip || signal == V93SafetyRecovered
	case V93Shadow:
		return signal == V93ShadowRecommendation
	default:
		return false
	}
}

// ObserveLocal is for *trusted in-process* collectors, not external packets or
// UAPI user-supplied trust claims. The socket ingress is kernel-local; other
// local sensor outputs are monitor assessments, not authenticated peer reports.
func (h *V93Hub) ObserveLocal(sensor V93Sensor, input V93Input) error {
	if !v93LocalValid(sensor, input.Signal) {
		return ErrV93Invalid
	}
	provenance, confidence := V93LocalMonitor, V93Medium
	if sensor == V93Socket {
		provenance = V93KernelLocal
	}
	return h.record(sensor, input, provenance, confidence)
}

// ObserveNetworkHint explicitly demotes network-originated, unauthenticated
// evidence. A network hint can never become peer-authenticated evidence.
func (h *V93Hub) ObserveNetworkHint(input V93Input) error {
	if input.Signal != V93NetworkSizeHint {
		return ErrV93Invalid
	}
	return h.record(V93NetworkHint, input, V93UntrustedNetwork, V93Low)
}

func (h *V93Hub) record(sensor V93Sensor, in V93Input, origin V93Provenance, confidence V93Confidence) error {
	if in.Scope != h.scope || in.Sequence == 0 {
		return ErrV93Invalid
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.clock()
	if now.IsZero() || (!h.lastClock.IsZero() && now.Before(h.lastClock)) {
		return ErrV93Clock
	}
	// A monotonic source sequence is never derived from an untrusted packet.
	if in.Sequence <= h.lastSequence[sensor] {
		return ErrV93Replay
	}
	if sensor == V93NetworkHint {
		if h.networkWindow.IsZero() || !now.Before(h.networkWindow.Add(V93Freshness)) {
			h.networkWindow = now
			h.networkCount = 0
		}
		if h.networkCount >= V93MaxNetworkHintsPerWindow {
			h.dropped++
			h.lastClock = now
			return ErrV93Quota
		}
		h.networkCount++
	}
	h.lastSequence[sensor] = in.Sequence
	h.lastClock = now
	h.observed[h.head] = V93Observation{Sequence: in.Sequence, Sensor: sensor, Signal: in.Signal,
		Value: in.Value, Provenance: origin, Confidence: confidence, ObservedAt: now}
	h.head = (h.head + 1) % V93Capacity
	if h.count < V93Capacity {
		h.count++
	}
	h.accepted++
	return nil
}

// Snapshot makes an immutable copy and excludes expired observations; neither
// UAPI nor packet workers are wired to this research-only diagnostic ledger.
func (h *V93Hub) Snapshot() (V93Snapshot, error) {
	// Successful reads advance the clock high-water mark too. Otherwise a
	// clock rewind between read-only snapshots could backdate evidence.
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.clock()
	if now.IsZero() || (!h.lastClock.IsZero() && now.Before(h.lastClock)) {
		return V93Snapshot{}, ErrV93Clock
	}
	h.lastClock = now
	out := V93Snapshot{Scope: h.scope, CapturedAt: now, TotalAccepted: h.accepted, DroppedUntrusted: h.dropped,
		Observations: make([]V93Observation, 0, h.count)}
	out.TrustedSequences = h.lastSequence
	out.TrustedSequences[V93NetworkHint] = 0
	start := (h.head - h.count + V93Capacity) % V93Capacity
	for i := 0; i < h.count; i++ {
		event := h.observed[(start+i)%V93Capacity]
		if !now.Before(event.ObservedAt) && now.Sub(event.ObservedAt) < V93Freshness {
			out.Observations = append(out.Observations, event)
		}
	}
	return out, nil
}
