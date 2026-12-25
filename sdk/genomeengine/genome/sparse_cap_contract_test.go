// SPDX-License-Identifier: Apache-2.0

package genome

import "testing"

// R21: an 8..16 Sparse cap is deliberate, not a minimum per-packet padding.
// Confirm the observed low-padding interval is possible without a malfunction.
func TestR21SparseCapContract(t *testing.T) {
	seenLow := false
	for i := 0; i < 256; i++ {
		cap := DeriveGenome(sampleSeed(byte(i))).Caps[ProfileSparse]
		if cap < 8 || cap > 16 {
			t.Fatalf("unexpected sparse cap %d", cap)
		}
		if cap <= 10 {
			seenLow = true
		}
		for s := 0; s <= cap; s++ {
			got := SelectGenomePadding(132, 1500, 4096, 64, cap, uint32(s))
			if got != s {
				t.Fatalf("cap %d sample %d got %d", cap, s, got)
			}
		}
		if got := SelectGenomePadding(1498, 1500, 4096, 64, cap, 2); got != 2 {
			t.Fatalf("headroom changed: %d", got)
		}
	}
	if !seenLow {
		t.Fatal("did not reproduce observed low cap")
	}
}
