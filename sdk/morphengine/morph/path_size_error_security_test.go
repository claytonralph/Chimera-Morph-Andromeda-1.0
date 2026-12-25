// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
	"time"
)

func TestV831ForgedRepeatedSizeErrorsCannotRatchetBeforeRearm(t *testing.T) {
	var p PathController
	now := time.Unix(17000000, 0)
	if !p.ObserveTooLargeWithFloorAt(now, 1400, 800) {
		t.Fatal("first reduction expected")
	}
	for i := 1; i < 100; i++ {
		if p.ObserveTooLargeWithFloorAt(now.Add(time.Duration(i)*time.Second), 1400, 800) {
			t.Fatal("repeat reduction accepted")
		}
	}
	ceiling, reductions := p.Snapshot()
	if ceiling != 1368 || reductions != 1 {
		t.Fatalf("ratcheted: %d/%d", ceiling, reductions)
	}
	if got := p.ClampAt(now.Add(PathRecoveryQuietPeriod), 1400); got != 1400 {
		t.Fatalf("recovery blocked: %d", got)
	}
}
func TestV831FloorPreventsReductionBelowUnpaddedBase(t *testing.T) {
	var p PathController
	now := time.Unix(17000000, 0)
	for i := 0; i < 24; i++ {
		p.ObserveTooLargeWithFloorAt(now.Add(time.Duration(i)*PathReductionRearmPeriod), 1400-i*32, 800)
	}
	ceiling, _ := p.Snapshot()
	if ceiling < 800 {
		t.Fatalf("below unpadded base: %d", ceiling)
	}
	if p.ObserveTooLargeWithFloorAt(now.Add(48*time.Hour), 799, 800) {
		t.Fatal("invalid floor admitted")
	}
}
func TestV831EvidenceCapturesLargestUnpaddedBase(t *testing.T) {
	var e PathBatchEvidence
	e.Observe(1200, 100)
	e.Observe(900, 10)
	if e.LargestBase != 1100 {
		t.Fatalf("floor: %d", e.LargestBase)
	}
	if _, ok := e.LearningCandidate(); !ok {
		t.Fatal("qualified batch lost")
	}
}
