// SPDX-License-Identifier: Apache-2.0

package peerstate

import "testing"

func TestStateLifecycleClearsOnlySecurityEvidence(t *testing.T) {
	var s State
	s.EndpointAuthenticatedNano.Store(12)
	s.EndpointInitiationNano.Store(13)
	s.RoundtripPending.Store(true)
	s.RoundtripNano.Store(14)
	s.AccountPadding(24)
	s.InboundInner(23)
	s.SubmittedInner(29)
	s.ClearSecurityEvidence()
	if s.EndpointAuthenticatedNano.Load() != 0 || s.EndpointInitiationNano.Load() != 0 || s.RoundtripPending.Load() || s.RoundtripNano.Load() != 0 {
		t.Fatal("security evidence survived key destruction")
	}
	if s.PaddingPackets.Load() != 1 || s.PaddingBytes.Load() != 24 || s.InnerInboundPackets.Load() != 1 || s.InnerInboundNano.Load() != 23 || s.InnerSendBatches.Load() != 1 || s.InnerSendNano.Load() != 29 {
		t.Fatal("accounting lost at key reset")
	}
}
