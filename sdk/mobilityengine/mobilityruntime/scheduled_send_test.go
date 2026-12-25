// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

import (
	"testing"
	"time"
)

func TestRecordAutoPortStartIsGenerationBound(t *testing.T) {
	s := SchedulerState{AutoHopInterval: 30 * time.Second, AutoHopGeneration: 14, AutoHopFailures: 2, AutoHopAttempts: 4, AutoHopLastResult: "idle"}
	if s.RecordAutoPortStart(13, false) {
		t.Fatal("accepted stale generation")
	}
	if s.AutoHopFailures != 2 || s.AutoHopAttempts != 4 || s.AutoHopLastResult != "idle" {
		t.Fatal("stale callback mutated counters")
	}
	if !s.RecordAutoPortStart(14, false) || s.AutoHopFailures != 3 || s.AutoHopLastResult != "failed_port_start" {
		t.Fatalf("failed callback accounting: %+v", s)
	}
	if !s.RecordAutoPortStart(14, true) || s.AutoHopAttempts != 5 || s.AutoHopLastResult != "preparing_port" {
		t.Fatalf("success callback accounting: %+v", s)
	}
}
