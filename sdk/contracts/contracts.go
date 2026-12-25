// SPDX-License-Identifier: Apache-2.0

// Package contracts contains dependency-neutral value types and interfaces
// shared across independently versioned Chimera modules. It must never import
// an engine, device adapter, platform API, or upstream WireGuard package.
package contracts

// ResourceProbeKind identifies a read-only host-resource availability check.
type ResourceProbeKind uint8

const (
	ProbePrimaryUDP ResourceProbeKind = iota + 1
	ProbeAuxiliaryUDP
	ProbeFirewallMark
)

// ResourceProbe is a value-only request. It deliberately contains no socket,
// Bind, file descriptor, or platform-specific handle.
type ResourceProbe struct {
	Kind ResourceProbeKind
	Port uint16
	Mark uint32
}

// InnerTrafficEvidence is the narrow peer-observation contract required by
// dataplane policy. Implementations must report local accounting only, never
// imply remote delivery.
type InnerTrafficEvidence interface {
	InboundInner(unixNano int64)
	SubmittedInner(unixNano int64)
}

// AuthenticatedPeerEvidence is the narrow evidence contract required by
// transport-control policy. Implementations must only clear a pending
// roundtrip after a cryptographically verified response/session derivation.
type AuthenticatedPeerEvidence interface {
	MarkRoundtripPending()
	RoundtripIsPending() bool
	ClearRoundtripPending()
	ObserveInitiation(unixNano int64)
	ObserveAuthenticated(unixNano int64)
	ObserveRoundtrip(unixNano int64)
	EndpointAuthenticatedAt() int64
	EndpointInitiationAt() int64
}
