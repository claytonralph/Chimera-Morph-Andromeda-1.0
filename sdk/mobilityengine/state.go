// SPDX-License-Identifier: Apache-2.0

package mobilityengine

import (
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/mobilityengine/mobilityruntime"
	"time"
)

// State is the single Core-owned configuration and scheduler state of one
// peer's mobility engine. The device endpoint mutex serializes access to it.
// Backend-owned endpoint objects, packet queues and timers are deliberately
// absent so the engine cannot accidentally operate the network.
type State struct {
	Candidates []string
	Selected   int
	Failover   bool
	LastSwitch time.Time
	Switches   uint64
	HopAllow   bool
	IPVerified bool
	Scheduler  mobilityruntime.SchedulerState
}

// ConfigurePool atomically records the approved candidate pool and resets all
// policy authority. The adapter is responsible for cancelling physical timers,
// hop/probe operations and validating the Bind before calling this method.
func (s *State) ConfigurePool(pool []string, current string, now time.Time) {
	s.Candidates = append([]string(nil), pool...)
	s.Failover = false
	s.IPVerified = false
	s.Selected = -1
	for i, endpoint := range s.Candidates {
		if endpoint == current {
			s.Selected = i
			break
		}
	}
	s.Scheduler.ResetVerifiedIPCursor(s.Selected)
	s.LastSwitch = now
}

// ObservedEndpoint updates the selected index after the backend has already
// authenticated the received packet. Observation never changes a route.
func (s *State) ObservedEndpoint(endpoint string) {
	s.Selected = -1
	for i, candidate := range s.Candidates {
		if candidate == endpoint {
			s.Selected = i
			return
		}
	}
}

// RecordSwitch records a committed route change, never a proposed endpoint.
func (s *State) RecordSwitch(selected int, now time.Time) {
	s.Selected = selected
	s.LastSwitch = now
	s.Switches++
}
