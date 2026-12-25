// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

import (
	"testing"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/devicepolicy"
)

func TestV11232PortSelectionAndGenerationSafeStart(t *testing.T) {
	s := SchedulerState{HopGeneration: 12, HopLastResult: "old"}
	s.ApplyPortSelection(ScheduledDecision{Index: -1, Status: "failed_entropy", EntropyFailure: true})
	s.ApplyPortSelection(ScheduledDecision{Index: -1, Status: "failed_entropy", EntropyFailure: true})
	if s.HopFailures != 1 || !s.HopEntropyOutage || s.HopLastResult != "failed_entropy" {
		t.Fatalf("outage should count once: %+v", s)
	}
	s.ApplyPortSelection(ScheduledDecision{Index: 0, EntropySuccess: true})
	if s.HopEntropyOutage || s.HopFailures != 1 {
		t.Fatalf("successful draw should clear outage but not failure history: %+v", s)
	}
	if s.RecordPortStart(11, true) || s.HopAttempts != 0 {
		t.Fatalf("stale success counted: %+v", s)
	}
	if s.RecordPortStart(11, false) || s.HopFailures != 1 {
		t.Fatalf("stale failure counted: %+v", s)
	}
	if !s.RecordPortStart(12, true) || s.HopAttempts != 1 || s.HopLastResult != "failed_entropy" {
		t.Fatalf("successful start with failure streak: %+v", s)
	}
	if !s.RecordPortStart(12, false) || s.HopFailures != 2 || s.HopLastResult != devicepolicy.MobilityFailed {
		t.Fatalf("failed start: %+v", s)
	}
	s.HopFailures = 0
	if !s.RecordPortStart(12, true) || s.HopLastResult != devicepolicy.MobilityPreparing {
		t.Fatalf("clean start should prepare: %+v", s)
	}
}

func TestV11232AutoSelectionAndChoiceAccounting(t *testing.T) {
	s := SchedulerState{AutoHopLastResult: "idle", AutoHopPreferIP: true}
	s.ApplyAutoSelection(AutoDecision{Index: -1, Status: "failed_entropy", EntropyFailure: true})
	s.ApplyAutoSelection(AutoDecision{Index: -1, Status: "failed_entropy", EntropyFailure: true})
	if s.AutoHopFailures != 1 || !s.AutoHopEntropyOutage {
		t.Fatalf("double-counted automatic outage: %+v", s)
	}
	s.ApplyAutoSelection(AutoDecision{Index: -1, Status: "busy"})
	if !s.AutoHopEntropyOutage || s.AutoHopLastResult != "busy" {
		t.Fatalf("neutral decision cleared outage: %+v", s)
	}
	s.ApplyAutoSelection(AutoDecision{Index: 3, UseIP: true, EntropySuccess: true})
	if s.AutoHopEntropyOutage {
		t.Fatalf("selected target should clear outage: %+v", s)
	}
	s.RecordAutoIPStart(false)
	if s.AutoHopFailures != 2 || s.AutoHopLastResult != "failed_ip_start" {
		t.Fatalf("failed IP start: %+v", s)
	}
	s.RecordAutoIPStart(true)
	if s.IpHopAttempts != 1 || s.AutoHopAttempts != 1 || s.AutoHopLastResult != "probing_ip" || s.AutoHopPreferIP {
		t.Fatalf("IP start: %+v", s)
	}
	s.RecordAutoPortChoice()
	if !s.AutoHopPreferIP {
		t.Fatalf("port choice must prefer IP next: %+v", s)
	}
}

func TestV11232IPSelectionAccountingAndHomeFallback(t *testing.T) {
	s := SchedulerState{IpHopLastResult: "idle", HopHome: "192.0.2.2:1234"}
	s.RecordIPNoSession()
	if s.IpHopLastResult != "no_session" || s.IpHopFailures != 0 {
		t.Fatalf("no session should be neutral: %+v", s)
	}
	s.RecordIPEntropy(false)
	s.RecordIPEntropy(false)
	if s.IpHopFailures != 1 || !s.IpHopEntropyOutage {
		t.Fatalf("IP entropy failure counted twice: %+v", s)
	}
	s.RecordIPEntropy(true)
	s.RecordIPStart(false)
	if s.IpHopFailures != 2 || s.IpHopEntropyOutage || s.IpHopLastResult != "failed_start" {
		t.Fatalf("IP start fail: %+v", s)
	}
	s.RecordIPStart(true)
	if s.IpHopAttempts != 1 || s.IpHopLastResult != devicepolicy.MobilityProbing {
		t.Fatalf("IP start success: %+v", s)
	}
	s.RecordHomeFallback()
	if s.HopHome != "" || s.HopLastResult != "fallback_to_home_unconfirmed" {
		t.Fatalf("home fallback: %+v", s)
	}
}
