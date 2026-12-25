// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"testing"
	"time"
)

func TestV1133TerminalCoordinatorRejectsNewEvidence(t *testing.T) {
	r, err := NewV1132SurvivalResearch(1133)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	_, err = r.EvaluateSyntheticOffline(V73Authority{}, 1, 2, V99Unknown, time.Now())
	if !errors.Is(err, ErrV100Rejected) {
		t.Fatalf("revoked authority accepted: %v", err)
	}
	if snap := r.Snapshot(); snap.State != "stopped" || snap.Initialized || snap.LiveAuthority != "none" {
		t.Fatalf("terminal coordinator still ready: %+v", snap)
	}
	if err = r.ObserveSyntheticOffline(1, V93SendAccepted); !errors.Is(err, ErrV100Rejected) {
		t.Fatalf("post-stop evidence admitted: %v", err)
	}
	if _, err = r.RecordTrialOffline(v94Authority(), V89Step{}); !errors.Is(err, ErrV100Rejected) {
		t.Fatalf("post-stop trial admitted: %v", err)
	}
	if _, err = r.EvaluateSyntheticOffline(v94Authority(), 2, 2, V99Unknown, time.Now().Add(time.Second)); !errors.Is(err, ErrV100Rejected) {
		t.Fatalf("post-stop assessment admitted: %v", err)
	}
	fresh, err := NewV1132SurvivalResearch(1134)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Stop()
	if snap := fresh.Snapshot(); !snap.Initialized || snap.State != "offline_study_ready" {
		t.Fatalf("new epoch did not initialize: %+v", snap)
	}
}

func TestV1133RejectedEvaluationCannotAdvanceClock(t *testing.T) {
	r, err := NewV1132SurvivalResearch(1135)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	start := r.labClock
	cases := []struct {
		seq       uint64
		class     uint8
		condition V99Condition
		delta     time.Duration
	}{
		{1, 0, V99Unknown, 2 * time.Hour},
		{0, 2, V99Unknown, 3 * time.Hour},
		{1, 2, 0, 4 * time.Hour},
	}
	for _, tc := range cases {
		if _, err := r.EvaluateSyntheticOffline(v94Authority(), tc.seq, tc.class, tc.condition, start.Add(tc.delta)); !errors.Is(err, ErrV100Rejected) {
			t.Fatalf("invalid evaluation accepted: %v", err)
		}
		if !r.labClock.Equal(start) {
			t.Fatalf("rejected evaluation changed committed clock: %v vs %v", r.labClock, start)
		}
	}
	if err := r.ObserveSyntheticOffline(1, V93SendAccepted); err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	if _, err := r.EvaluateSyntheticOffline(v94Authority(), 1, 2, V99Unknown, at); err != nil {
		t.Fatalf("valid evaluation failed: %v", err)
	}
	committed := r.labClock
	if _, err := r.EvaluateSyntheticOffline(v94Authority(), 1, 2, V99Unknown, at.Add(time.Second)); !errors.Is(err, ErrV100Rejected) {
		t.Fatalf("replay accepted: %v", err)
	}
	if !r.labClock.Equal(committed) {
		t.Fatal("replayed evaluation moved committed clock")
	}
}
