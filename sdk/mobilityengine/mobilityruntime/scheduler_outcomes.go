// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

// Chimera scheduler result accounting is Core-owned. All methods require the
// caller to hold the device adapter's endpoint lock. They perform no network,
// timer, socket or cryptographic operations.

import "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/devicepolicy"

// ApplyPortSelection records the selection diagnostic and counts a continuous
// entropy outage once, preserving the V11.231 retry/backoff semantics.
func (s *SchedulerState) ApplyPortSelection(d ScheduledDecision) {
	if d.Status != "" {
		s.HopLastResult = d.Status
	}
	if d.EntropySuccess {
		s.HopEntropyOutage = false
	}
	if d.EntropyFailure {
		if !s.HopEntropyOutage {
			s.HopFailures++
		}
		s.HopEntropyOutage = true
	}
}

// RecordPortStart ignores results from an invalidated scheduler generation.
// The network operation happens outside the endpoint lock; device must acquire
// the lock again before reporting its result.
func (s *SchedulerState) RecordPortStart(generation uint64, started bool) bool {
	if generation != s.HopGeneration {
		return false
	}
	if !started {
		s.HopFailures++
		s.HopLastResult = devicepolicy.MobilityFailed
	} else {
		s.HopAttempts++
		if s.HopFailures == 0 {
			s.HopLastResult = devicepolicy.MobilityPreparing
		}
	}
	return true
}

// ApplyAutoSelection records the status of an automatic port/IP choice, without
// treating an omitted or blocked selection as an entropy recovery.
func (s *SchedulerState) ApplyAutoSelection(d AutoDecision) {
	if d.Status != "" {
		s.AutoHopLastResult = d.Status
	}
	if d.EntropyFailure {
		if !s.AutoHopEntropyOutage {
			s.AutoHopFailures++
		}
		s.AutoHopEntropyOutage = true
	} else if d.Index >= 0 {
		s.AutoHopEntropyOutage = false
	}
}

// RecordAutoIPStart records an authenticated IP-probe start, not its eventual
// success. Completion and rollback are accounted by RecordScheduledProbe.
func (s *SchedulerState) RecordAutoIPStart(started bool) {
	if !started {
		s.AutoHopFailures++
		s.AutoHopLastResult = "failed_ip_start"
		return
	}
	s.IpHopAttempts++
	s.AutoHopAttempts++
	s.AutoHopLastResult = "probing_ip"
	s.AutoHopPreferIP = false
}

// RecordAutoPortChoice preserves alternation after an eligible port target.
// The later network-start result is recorded by RecordAutoPortStart.
func (s *SchedulerState) RecordAutoPortChoice() { s.AutoHopPreferIP = true }

// ApplyIPSelection records one Core-owned scheduled-IP decision. As with port
// selection, a sustained entropy outage counts once and an invalid or blocked
// tick cannot manufacture a failed network attempt.
func (s *SchedulerState) ApplyIPSelection(d ScheduledDecision) {
	if d.Status != "" {
		s.IpHopLastResult = d.Status
	}
	if d.EntropySuccess {
		s.IpHopEntropyOutage = false
	}
	if d.EntropyFailure {
		if !s.IpHopEntropyOutage {
			s.IpHopFailures++
		}
		s.IpHopEntropyOutage = true
	}
}

func (s *SchedulerState) RecordIPNoSession() { s.IpHopLastResult = "no_session" }

// RecordIPEntropy updates the selected-IP scheduler's outage state; a
// successful random draw clears an outage even if starting the probe fails.
func (s *SchedulerState) RecordIPEntropy(success bool) {
	if success {
		s.IpHopEntropyOutage = false
		return
	}
	if !s.IpHopEntropyOutage {
		s.IpHopFailures++
	}
	s.IpHopEntropyOutage = true
	s.IpHopLastResult = "failed_entropy"
}

func (s *SchedulerState) RecordIPStart(started bool) {
	if started {
		s.IpHopAttempts++
		s.IpHopLastResult = devicepolicy.MobilityProbing
	} else {
		s.IpHopFailures++
		s.IpHopLastResult = "failed_start"
	}
}

// RecordHomeFallback captures the declared unconfirmed fallback, not a
// successful path proof. Actual endpoint switching is the adapter's job.
func (s *SchedulerState) RecordHomeFallback() {
	s.HopLastResult = "fallback_to_home_unconfirmed"
	s.HopHome = ""
}
