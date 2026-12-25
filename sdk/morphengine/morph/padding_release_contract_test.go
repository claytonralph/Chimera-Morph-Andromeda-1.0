// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
	"time"
)

// V6.9 is intentionally behavior-neutral. These tests guard previously fixed
// socket/PMTU/shaping invariants without claiming a real network experiment.
func TestV69NoSizeErrorCannotBlockPacing(t *testing.T) {
	var guard SafetyGuard
	start := time.Unix(98765, 0)
	guard.ObserveFailure(start, SafetyDatagramTooLarge)
	if guard.PaddingAllowed(start) {
		t.Fatal("EMSGSIZE must inhibit optional padding")
	}
	if !guard.PacingAllowed(start) {
		t.Fatal("EMSGSIZE must not disable pacing")
	}
	for i := 0; i < 100; i++ {
		guard.ObserveSuccess(start.Add(time.Duration(i) * time.Second))
	}
	if guard.PaddingAllowed(start.Add(V6OversizeQuietPeriod - time.Nanosecond)) {
		t.Fatal("early latch release")
	}
	if !guard.PaddingAllowed(start.Add(V6OversizeQuietPeriod)) {
		t.Fatal("latch must expire")
	}
}
func TestV69ConfigurableCapsNeverExceedPaddingBudget(t *testing.T) {
	for cap := 0; cap <= 256; cap++ {
		for _, inner := range []int{1, 320, 321, 900, 901, 1300} {
			for profile := uint32(0); profile <= 3; profile++ {
				for _, bulk := range []bool{false, true} {
					got := ShapingPaddingCapV64(cap, inner, bulk, ShapingProfile(profile))
					if got < 0 || got > cap {
						t.Fatalf("cap=%d inner=%d profile=%d bulk=%v result=%d", cap, inner, profile, bulk, got)
					}
				}
			}
		}
	}
}
func TestV69DiagnosticsCannotProgressLearnedMTU(t *testing.T) {
	var path PathController
	start := time.Unix(666666, 0)
	path.ObserveTooLargeAt(start, 1452)
	before, reductions := path.Snapshot()
	for i := 0; i < 512; i++ {
		path.RecoverySnapshotAt(start.Add(24 * time.Hour))
	}
	after, afterReductions := path.Snapshot()
	if before != after || reductions != afterReductions {
		t.Fatal("read-only diagnostics mutated PMTU state")
	}
}
