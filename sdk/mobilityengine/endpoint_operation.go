// SPDX-License-Identifier: Apache-2.0

// Split from Chimera endpoint transaction preflight.
package mobilityengine

// EndpointOperationKind is independent of backend field names and framing.
type EndpointOperationKind uint8

const (
	SelectPeer EndpointOperationKind = iota + 1
	ReplacePeers
	RemovePeer
	UpdateExistingPeer
	SetEndpoint
	SetCandidatePool
	SelectCandidate
	SetVerifiedFailover
	SetPortSchedule
	SetIPSchedule
	SetProbeIndex
	SetAutomaticFailover
)

// Value is an adapter-supplied scalar or numeric endpoint list. The engine
// retains the original numeric validation and staged transaction policy.
type EndpointOperation struct {
	Kind  EndpointOperationKind
	Value string
}
