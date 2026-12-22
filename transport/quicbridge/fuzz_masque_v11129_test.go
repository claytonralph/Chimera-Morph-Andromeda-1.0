// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"testing"
	"time"
)

// In production these byte slices have already passed QUIC/TLS authentication.
// Fuzz the inner extension parser separately from TLS and reject bad lengths.
func FuzzV11129HTTP3Fragment(f *testing.F) {
	f.Add([]byte{masqueDataTag, 1})
	f.Add([]byte{masquePartTag})
	f.Add(make([]byte, MaxWirePacket))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxWirePacket+128 {
			return
		}
		var assembler masqueAssembler
		now := time.Unix(1_700_000_000, 0)
		p, complete, _ := assembler.accept(b, now)
		if complete && (len(p) == 0 || len(p) > MASQUELargePacket) {
			t.Fatalf("invalid completed packet size %d", len(p))
		}
		if len(assembler.pending) > masquePendingMax {
			t.Fatal("unbounded pending messages")
		}
	})
}
