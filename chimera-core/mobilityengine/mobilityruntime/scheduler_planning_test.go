// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

import (
	"testing"
	"time"
)

func TestV11231ArmDecisionMatchesLegacyTimerPolicy(t *testing.T) {
	var s SchedulerState
	s.ConfigurePort(30*time.Second, "server")
	s.RevokePortTimer()
	plan := s.PlanPortArm(true, zeroEntropy{})
	if !plan.Active || plan.RetryEntropy || plan.Generation != s.HopGeneration || plan.Delay < 30*time.Second || plan.Delay > 36*time.Second {
		t.Fatalf("unexpected jitter: %+v", plan)
	}
	s.HopInterval = 0
	off := s.PlanPortArm(true, zeroEntropy{})
	if off.Active || off.Delay != 0 || off.RetryEntropy {
		t.Fatalf("disabled schedule armed: %+v", off)
	}
}

type zeroEntropy struct{}

func (zeroEntropy) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = 0
	}
	return len(b), nil
}
