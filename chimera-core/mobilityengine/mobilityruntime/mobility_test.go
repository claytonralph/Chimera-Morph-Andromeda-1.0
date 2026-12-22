// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

import (
	"math"
	"testing"
	"time"
)

func TestCandidateClassificationAndStrictPreflight(t *testing.T) {
	pool := []string{"192.0.2.1:10", "192.0.2.1:11", "198.51.100.2:10", "invalid"}
	if _, _, err := Candidates(pool[0], pool, true); err == nil {
		t.Fatal("invalid candidate accepted")
	}
	ports, ips, err := Candidates(pool[0], pool, false)
	if err != nil || len(ports) != 1 || ports[0] != 1 || len(ips) != 1 || ips[0] != 2 {
		t.Fatalf("classification %v %v %v", ports, ips, err)
	}
	if _, _, err := Candidates("unparseable", pool, false); err == nil {
		t.Fatal("invalid active endpoint")
	}
}
func TestBackoffOverflowAndOrdinary(t *testing.T) {
	for _, v := range []struct {
		fail uint64
		want time.Duration
	}{{0, time.Minute}, {1, 2 * time.Minute}, {2, 4 * time.Minute}, {math.MaxUint32, 4 * time.Minute}} {
		got, err := Backoff(time.Minute, v.fail)
		if err != nil || got != v.want {
			t.Fatalf("%d: %v %v", v.fail, got, err)
		}
	}
	if _, err := Backoff(time.Duration(math.MaxInt64), 2); err == nil {
		t.Fatal("overflow accepted")
	}
}
func TestHomeFallbackRequiresConfiguredOriginalAndQuietPeriod(t *testing.T) {
	now := time.Now()
	s := HomeFallbackSnapshot{Now: now, Retries: 2, TimersActive: true, Interval: time.Minute, Home: "192.0.2.1:10", Current: "192.0.2.1:11", LastSwitch: now.Add(-time.Minute), Candidates: []string{"192.0.2.1:10", "192.0.2.1:11"}}
	if got := HomeFallbackIndex(s); got != 0 {
		t.Fatalf("wanted configured home, got %d", got)
	}
	s.HopState = "preparing"
	if HomeFallbackIndex(s) >= 0 {
		t.Fatal("overrode pending hop")
	}
	s.HopState = "timed_out"
	s.LastSwitch = now
	if HomeFallbackIndex(s) >= 0 {
		t.Fatal("holdoff bypass")
	}
	s.LastSwitch = now.Add(-time.Minute)
	s.Candidates = []string{"192.0.2.1:11"}
	if HomeFallbackIndex(s) >= 0 {
		t.Fatal("unconfigured home accepted")
	}
	s.Candidates = []string{"192.0.2.1:10"}
	s.ProbePending = true
	if HomeFallbackIndex(s) >= 0 {
		t.Fatal("pending probe bypass")
	}
}
