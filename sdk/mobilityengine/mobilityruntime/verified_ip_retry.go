// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

import (
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/devicepolicy"
)

// VerifiedIPRetryCandidate chooses an already configured, different-IP
// destination for a retry-driven authenticated probe. This is a pure policy
// decision: it never alters endpoint state, starts a probe, or sends traffic.
// The device adapter supplies a current authenticated-transport snapshot
// while holding its endpoint lock.
func (s *SchedulerState) VerifiedIPRetryCandidate(now time.Time, cooldown time.Duration, selected int, current string, candidates []string, eligible bool) int {
	if !eligible || now.Sub(s.IpLastAttempt) < cooldown {
		return -1
	}
	start := s.IpRetryCursor
	if start < -1 || start >= len(candidates) {
		start = selected
	}
	return devicepolicy.CrossIPRetryCandidate(candidates, start, current)
}

// RecordVerifiedIPRetryStart is called ONLY after the adapter successfully
// stages an authenticated candidate probe. Failed staging must not consume
// the cooldown or move the cursor.
func (s *SchedulerState) RecordVerifiedIPRetryStart(index int, now time.Time) {
	s.IpRetryCursor = index
	s.IpLastAttempt = now
}

// ConfigureVerifiedIPFailover preserves the old retry semantics: opting in
// resets the candidate cursor, while both enable and disable start a fresh
// cooldown window. The actual opt-in flag and probe lifecycle are adapter-owned.
func (s *SchedulerState) ConfigureVerifiedIPFailover(enable bool, selected int, now time.Time) {
	if enable {
		s.IpRetryCursor = selected
	}
	s.IpLastAttempt = now
}

// ResetVerifiedIPCursor follows an explicit operator endpoint-pool change.
func (s *SchedulerState) ResetVerifiedIPCursor(selected int) {
	s.IpRetryCursor = selected
}

// DisableIPScheduler clears the configured interval. The adapter must revoke
// its generation and cancel the timer before calling this method.
func (s *SchedulerState) DisableIPScheduler() {
	s.IpHopInterval = 0
}

// DisablePortScheduler and DisableAutoScheduler clear only policy intervals.
// Callers must revoke and cancel backend-owned timers before invoking them.
func (s *SchedulerState) DisablePortScheduler() { s.HopInterval = 0 }
func (s *SchedulerState) DisableAutoScheduler() { s.AutoHopInterval = 0 }
