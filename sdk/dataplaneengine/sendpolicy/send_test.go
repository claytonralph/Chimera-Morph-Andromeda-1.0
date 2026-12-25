// SPDX-License-Identifier: Apache-2.0

package sendpolicy

import (
	"errors"
	"fmt"
	morph "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine/morph"
	"runtime"
	"syscall"
	"testing"
)

func TestBatchPacingAndMetadata(t *testing.T) {
	b := NewBatch()
	if b.HasData || b.HasKeepalive || !b.AllDataSmall {
		t.Fatal("bad initial batch")
	}
	b.Add(false, 64, 180, 20)
	if !b.HasData || !b.AllDataSmall || b.HasKeepalive || b.Evidence.Packets != 1 {
		t.Fatal("bad batch")
	}
	if !ScheduleEligible(b, true, true, true) {
		t.Fatal("small data-only batch not scheduled")
	}
	b.Add(true, 0, 80, 0)
	if !b.HasKeepalive || ScheduleEligible(b, true, true, false) {
		t.Fatal("keepalive must disable timing")
	}
	b = NewBatch()
	b.Add(false, morph.SchedulerSmallMax+1, 450, 30)
	if b.AllDataSmall || ScheduleEligible(b, true, true, true) || !ScheduleEligible(b, true, true, false) {
		t.Fatal("size scheduler regression")
	}
	b = NewBatch()
	for i := 0; i < 5; i++ {
		b.Add(false, 60, 140, 10)
	}
	if ScheduleEligible(b, true, true, true) {
		t.Fatal("oversize batch paced")
	}
	for _, tc := range []struct{ m, t, d, k, want bool }{{true, true, true, false, true}, {true, true, true, true, false}, {true, false, true, false, false}, {false, true, true, false, false}, {true, true, false, false, false}} {
		if PaceEligible(tc.m, tc.t, tc.d, tc.k) != tc.want {
			t.Fatalf("bad eligible %+v", tc)
		}
	}
}

func TestSendEvidenceAndOutcome(t *testing.T) {
	b := NewBatch()
	b.Add(false, 60, 200, 40)
	good := Assess(SendResult{HasData: true, Submitted: true, MorphEnabled: true, AdaptiveEnabled: true, SafetyEnabled: true, PathEnabled: true, Evidence: b.Evidence})
	if !good.CountAccepted || !good.ObserveLocalAccepted || !good.GuardSuccess || !good.AdaptiveSuccessCandidate || good.GuardFailure || good.PathLearn {
		t.Fatalf("bad successful observation: %+v", good)
	}
	short := FailingEvidence(true, 0, 1, 200, 40)
	sizeCode, networkCode := syscall.EMSGSIZE, syscall.ENETUNREACH
	if runtime.GOOS == "windows" {
		sizeCode, networkCode = syscall.Errno(10040), syscall.Errno(10051)
	}
	sizeErr := fmt.Errorf("wrapped: %w", sizeCode)
	o := Assess(SendResult{HasData: true, Err: sizeErr, MorphEnabled: true, AdaptiveEnabled: true, SafetyEnabled: true, PathEnabled: true, Evidence: short})
	if !o.GuardFailure || o.GuardReason != morph.SafetyUnverifiedPaddedTooLarge || !o.PathLearn || o.PathAttempted != 200 || o.PathBase != 160 {
		t.Fatalf("bad attributable oversize: %+v", o)
	}
	ambiguous := FailingEvidence(false, 0, 1, 200, 40)
	o = Assess(SendResult{HasData: true, Err: sizeErr, MorphEnabled: true, SafetyEnabled: true, PathEnabled: true, Evidence: ambiguous})
	if o.PathLearn || !o.PathAmbiguous || o.GuardFailure {
		t.Fatalf("unindexed send latched padding: %+v", o)
	}
	for _, tc := range []struct {
		idx, count int
		indexed    bool
	}{{-1, 1, true}, {1, 1, true}, {0, 1, false}} {
		ev := FailingEvidence(tc.indexed, tc.idx, tc.count, 200, 40)
		if _, ok := ev.LearningCandidate(); ok {
			t.Fatalf("unsafe candidate: %+v", tc)
		}
	}
	o = Assess(SendResult{HasData: true, Err: networkCode, MorphEnabled: true, AdaptiveEnabled: true, SafetyEnabled: true, PathEnabled: true})
	if !o.ObserveLocalFailure || !o.AdaptiveFailure || !o.GuardFailure || o.GuardReason != morph.SafetyTransientSendFailure || o.PathLearn {
		t.Fatalf("network evidence misclassified: %+v", o)
	}
	o = Assess(SendResult{HasData: false, Submitted: true, Err: nil, SafetyEnabled: true})
	if o.CountAccepted || o.ObserveLocalAccepted || !o.GuardSuccess {
		t.Fatal("keepalive success semantics changed")
	}
	o = Assess(SendResult{HasData: true, Submitted: false, SafetyEnabled: true, Err: nil})
	if o.CountAccepted || o.GuardSuccess || o.ObserveLocalFailure {
		t.Fatal("unknown send progress became success")
	}
	o = Assess(SendResult{HasData: true, Err: errors.New("non-network failure"), MorphEnabled: true, AdaptiveEnabled: true, SafetyEnabled: true})
	if o.ObserveLocalFailure || o.AdaptiveFailure || o.GuardFailure {
		t.Fatal("arbitrary error became network signal")
	}
}
