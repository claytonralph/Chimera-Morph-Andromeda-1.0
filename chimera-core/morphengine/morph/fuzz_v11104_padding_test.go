// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import "testing"

// FuzzV11104PaddingEnvelope checks that the live, genome, and behavioral
// selectors never exceed the caller's remaining authenticated packet budget.
// These are local invariants, not statistical indistinguishability claims.
func FuzzV11104PaddingEnvelope(f *testing.F) {
	for _, s := range [][6]uint32{
		{0, 1100, 1100, 256, 1, 0}, {1000, 1100, 1100, 256, 2, 0xffffffff},
		{1100, 1100, 1100, 256, 3, 42}, {1420, 1100, 2000, 256, 0, 2},
		{4, 500, 65535, 256, 0, 12}, {1, 0, 100, 50, 2, 0},
	} {
		f.Add(s[0], s[1], s[2], s[3], s[4], s[5])
	}
	f.Fuzz(func(t *testing.T, packet, wire, buf, cap, profile, sample uint32) {
		packet = packet % 2049
		wire = wire % 4097
		buf = buf % 4097
		cap = cap % 513
		limit := int(wire) - int(packet)
		if room := int(buf) - int(packet); room < limit {
			limit = room
		}
		if limit < 0 {
			limit = 0
		}
		if limit > int(cap) {
			limit = int(cap)
		}
		if limit > MaxPaddingConfig {
			limit = MaxPaddingConfig
		}
		for mode := Profile(0); mode <= ProfileWide; mode++ {
			extra := SelectLivePadding(int(packet), int(wire), int(buf), int(cap), mode, sample)
			if extra < 0 || extra > limit {
				t.Fatalf("profile %d exceeds budget: %d > %d", mode, extra, limit)
			}
		}
		if extra := SelectLivePadding(int(packet), int(wire), int(buf), int(cap), Profile(profile%255), sample); extra < 0 || extra > limit {
			t.Fatalf("invalid profile exceeded envelope: %d", extra)
		}
		if extra := SelectGenomePadding(int(packet), int(wire), int(buf), int(cap), int(cap), sample); extra < 0 || extra > limit {
			t.Fatalf("genome exceeded envelope: %d", extra)
		}
		for state := TrafficState(0); state <= TrafficBulk; state++ {
			extra := SelectBehavioralPadding(int(packet), int(wire), int(buf), int(cap), int(cap), state, sample)
			if extra < 0 || extra > limit {
				t.Fatalf("behavior state %d exceeded envelope: %d", state, extra)
			}
		}
	})
}
