// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

// The ownership boundary for scheduled native UDP mobility is Chimera Core.
// These methods are called only while the backend holds its endpoint lock.
// Timers, locks, authenticated sends and socket mutations remain in the adapter.
import (
	"io"
	"time"
)

// ArmPlan is a pure plan for a backend-owned timer, tied to one generation.
// An inactive plan must never create an immediate callback.
type ArmPlan struct {
	Generation   uint64
	Active       bool
	RetryEntropy bool
	Delay        time.Duration
}

func (s *SchedulerState) RevokePortTimer() { s.HopGeneration++ }
func (s *SchedulerState) RevokeIPTimer()   { s.IpHopGeneration++ }
func (s *SchedulerState) RevokeAutoTimer() { s.AutoHopGeneration++ }

func planArm(generation uint64, interval time.Duration, failures *uint64, outage *bool, last *string, running bool, entropy io.Reader) ArmPlan {
	plan := ArmPlan{Generation: generation}
	if interval == 0 || !running {
		return plan
	}
	decision := NextTimer(TimerInput{Interval: interval, Failures: *failures, EntropyOutage: *outage, Entropy: entropy})
	*failures, *outage = decision.Failures, decision.EntropyOutage
	if decision.RetryEntropy {
		*last = "failed_entropy"
	}
	plan.Active, plan.RetryEntropy, plan.Delay = true, decision.RetryEntropy, decision.Delay
	return plan
}

func (s *SchedulerState) PlanPortArm(running bool, entropy io.Reader) ArmPlan {
	return planArm(s.HopGeneration, s.HopInterval, &s.HopFailures, &s.HopEntropyOutage, &s.HopLastResult, running, entropy)
}
func (s *SchedulerState) PlanIPArm(running bool, entropy io.Reader) ArmPlan {
	return planArm(s.IpHopGeneration, s.IpHopInterval, &s.IpHopFailures, &s.IpHopEntropyOutage, &s.IpHopLastResult, running, entropy)
}
func (s *SchedulerState) PlanAutoArm(running bool, entropy io.Reader) ArmPlan {
	return planArm(s.AutoHopGeneration, s.AutoHopInterval, &s.AutoHopFailures, &s.AutoHopEntropyOutage, &s.AutoHopLastResult, running, entropy)
}
