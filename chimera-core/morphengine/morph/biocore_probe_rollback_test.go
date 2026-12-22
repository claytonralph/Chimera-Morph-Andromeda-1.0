// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
	"time"
)

func TestV841UnconfirmedProbeFailureRollsBackWithoutRatchet(t *testing.T) {
	var p PathController
	t0 := time.Unix(1200, 0)
	if !p.ObserveTooLargeWithFloorAt(t0, 1400, 800) {
		t.Fatal("initial reduction rejected")
	}
	if got := p.ClampAt(t0, 1400); got != 1368 {
		t.Fatalf("initial clamp %d", got)
	}
	if got := p.ClampAt(t0.Add(16*time.Minute), 1400); got != 1400 {
		t.Fatalf("upward probe %d", got)
	}
	if p.ObserveTooLargeWithFloorAt(t0.Add(16*time.Minute+time.Second), 1400, 800) {
		t.Fatal("unverified second reduction accepted")
	}
	if got := p.ClampAt(t0.Add(17*time.Minute), 1400); got != 1368 {
		t.Fatalf("failed probe didn't roll back: %d", got)
	}
	for i := 18; i < 59; i++ {
		p.ObserveTooLargeWithFloorAt(t0.Add(time.Duration(i)*time.Minute), 1400, 800)
		if got := p.ClampAt(t0.Add(time.Duration(i)*time.Minute), 1400); got != 1368 {
			t.Fatalf("ratchet at minute %d: %d", i, got)
		}
	}
	if _, n := p.Snapshot(); n != 1 {
		t.Fatalf("repeat errors counted as reductions: %d", n)
	}
	if got := p.ClampAt(t0.Add(time.Hour), 1400); got != 1400 {
		t.Fatalf("rearm never recovered %d", got)
	}
}
func TestV841NoSpuriousFallbackWithoutProbe(t *testing.T) {
	var p PathController
	t0 := time.Unix(1234, 0)
	p.ObserveTooLargeWithFloorAt(t0, 1400, 800)
	for i := 1; i < 15; i++ {
		p.ObserveTooLargeWithFloorAt(t0.Add(time.Duration(i)*time.Minute), 1400, 800)
	}
	if got := p.ClampAt(t0.Add(14*time.Minute), 1400); got != 1368 {
		t.Fatalf("unexpected clamp %d", got)
	}
}
func TestV841ReflexRejectedOnInconsistentTelemetry(t *testing.T) {
	window := V83WindowAssessment{Quality: "bounded_local_capture", Evidence: "local_observation_unverified"}
	pulse := V82LocalPulse{CapturedAt: time.Now(), FeedbackLevel: 0}
	for _, state := range []string{"changed_during_capture", "invalid_or_stale"} {
		got := EvaluateConsistentReflexV841(window, V84Consistency{State: state, Evidence: "non_atomic_local_comparison"}, pulse, time.Now())
		if got.State != "invalid_or_stale_local_sample" || got.Evidence != "unverified" {
			t.Fatalf("inconsistent pulse admitted: %+v", got)
		}
	}
	good := V84Consistency{State: "endpoint_states_unchanged", Evidence: "non_atomic_local_comparison"}
	if got := EvaluateConsistentReflexV841(window, good, pulse, time.Now()); got.State != "no_current_local_fault_signal" {
		t.Fatalf("valid pulse rejected: %+v", got)
	}
	if got := EvaluateConsistentReflexV841(V83WindowAssessment{Quality: "overlong_capture"}, good, pulse, time.Now()); got.State != "invalid_or_stale_local_sample" {
		t.Fatalf("invalid window admitted: %+v", got)
	}
}
