// SPDX-License-Identifier: Apache-2.0

package peerstate

// State owns Chimera-specific per-peer local observations. It must never be
// copied after first use: its atomic fields are live, independently updated
// counters and monotonic-ish observation timestamps, NOT proof of remote
// delivery. Peer identity, Noise keys, sockets and timers remain with the
// upstream-compatible device adapter.
import (
	"sync/atomic"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
)

type State struct {
	PaddingBytes              atomic.Uint64
	PaddingPackets            atomic.Uint64
	PerfSequence              atomic.Uint64
	SelectSamples             atomic.Uint64
	SelectNS                  atomic.Uint64
	PositiveSamples           atomic.Uint64
	PositiveNS                atomic.Uint64
	EndpointAuthenticatedNano atomic.Int64
	EndpointInitiationNano    atomic.Int64
	RoundtripPending          atomic.Bool
	RoundtripNano             atomic.Int64
	InnerInboundPackets       atomic.Uint64
	InnerInboundNano          atomic.Int64
	InnerSendBatches          atomic.Uint64
	InnerSendNano             atomic.Int64
}

// ClearSecurityEvidence removes proof that belonged to keys which have just
// been destroyed. Data-plane accounting intentionally survives peer restarts.
// The caller is responsible for serializing this against key destruction.
func (s *State) ClearSecurityEvidence() {
	s.EndpointAuthenticatedNano.Store(0)
	s.EndpointInitiationNano.Store(0)
	s.RoundtripPending.Store(false)
	s.RoundtripNano.Store(0)
}

// AccountPadding is local packaging evidence, not evidence of successful send.
func (s *State) AccountPadding(bytes uint64) {
	s.PaddingBytes.Add(bytes)
	s.PaddingPackets.Add(1)
}

// InboundInner records authenticated IP that passed AllowedIPs, not TUN delivery.
func (s *State) InboundInner(unixNano int64) {
	s.InnerInboundPackets.Add(1)
	s.InnerInboundNano.Store(unixNano)
}

// SubmittedInner records a locally confirmed Bind submission, not remote receipt.
func (s *State) SubmittedInner(unixNano int64) {
	s.InnerSendBatches.Add(1)
	s.InnerSendNano.Store(unixNano)
}

// ObserveInitiation tracks the authenticated initiating direction but does not
// clear any pending outbound round-trip proof.
func (s *State) ObserveInitiation(unixNano int64) {
	s.EndpointInitiationNano.Store(unixNano)
	s.EndpointAuthenticatedNano.Store(unixNano)
}

// ObserveAuthenticated records a valid non-initiation packet without implying
// that it acknowledges or completes an outbound handshake.
func (s *State) ObserveAuthenticated(unixNano int64) {
	s.EndpointAuthenticatedNano.Store(unixNano)
}

// ObserveRoundtrip is only for successful local Noise initiation/response
// derivation, not arbitrary inbound encrypted traffic.
func (s *State) ObserveRoundtrip(unixNano int64) {
	s.RoundtripNano.Store(unixNano)
	s.RoundtripPending.Store(false)
}

// MarkRoundtripPending records locally submitted data that requires a verified
// cryptographic response before the transport watchdog can be cleared.
func (s *State) MarkRoundtripPending() { s.RoundtripPending.Store(true) }

// RoundtripIsPending reports whether verified response evidence is outstanding.
func (s *State) RoundtripIsPending() bool { return s.RoundtripPending.Load() }

// ClearRoundtripPending is reserved for verified response/session derivation
// or explicit peer shutdown.
func (s *State) ClearRoundtripPending() { s.RoundtripPending.Store(false) }

func (s *State) EndpointAuthenticatedAt() int64 { return s.EndpointAuthenticatedNano.Load() }
func (s *State) EndpointInitiationAt() int64    { return s.EndpointInitiationNano.Load() }

var (
	_ contracts.InnerTrafficEvidence      = (*State)(nil)
	_ contracts.AuthenticatedPeerEvidence = (*State)(nil)
)
