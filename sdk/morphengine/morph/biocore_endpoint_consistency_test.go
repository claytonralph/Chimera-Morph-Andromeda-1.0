// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
)

func TestV84Consistency(t *testing.T) {
	valid := V83WindowAssessment{Quality: "bounded_local_capture", Evidence: "local_observation_unverified"}
	a := V84Endpoint{FeedbackLevel: 1, PathCeiling: 1380, PathReductions: 2}
	if got := AssessConsistencyV84(valid, a, a); got.State != "endpoint_states_unchanged" {
		t.Fatal(got)
	}
	b := a
	b.PathCeiling = 1360
	if got := AssessConsistencyV84(valid, a, b); got.State != "changed_during_capture" {
		t.Fatal(got)
	}
	b = a
	b.GuardTrips++
	if got := AssessConsistencyV84(valid, a, b); got.State != "changed_during_capture" {
		t.Fatal(got)
	}
	b = a
	b.FeedbackLevel = 3
	if got := AssessConsistencyV84(valid, a, b); got.State != "invalid_or_stale" {
		t.Fatal(got)
	}
	b = a
	b.PacingSuspended = true
	if got := AssessConsistencyV84(valid, a, b); got.State != "invalid_or_stale" {
		t.Fatal(got)
	}
	if got := AssessConsistencyV84(V83WindowAssessment{Quality: "overlong_capture"}, a, a); got.State != "invalid_or_stale" {
		t.Fatal(got)
	}
}
func TestV84ConcurrentReadOnly(t *testing.T) {
	a := V84Endpoint{PathCeiling: 1380}
	w := V83WindowAssessment{Quality: "bounded_local_capture", Evidence: "local_observation_unverified"}
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 400; j++ {
				if AssessConsistencyV84(w, a, a).State != "endpoint_states_unchanged" {
					t.Error("non-deterministic")
				}
			}
		}()
	}
	wg.Wait()
}
