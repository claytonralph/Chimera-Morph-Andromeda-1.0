// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

import (
	"testing"
	"time"
)

// V11.272: only one current Core generation may authorize a scheduled
// cross-IP selection. A previously valid callback cannot outlive rearming.
func TestV11272ScheduledIPSelectionAuthority(t *testing.T) {
	base := ScheduledIPSelection{
		Current:            "[2001:db8::1]:51820",
		Candidates:         []string{"[2001:db8::1]:51820", "[2001:db8::1]:51821", "[2001:db8::2]:51820"},
		ExpectedGeneration: 4, ActiveGeneration: 4, Interval: time.Minute,
		PeerRunning: true, HasSession: true,
	}
	if d := SelectScheduledIP(base); d.Index != 2 || !d.EntropySuccess || d.EntropyFailure {
		t.Fatalf("IPv6 distinct-IP selection: %+v", d)
	}
	for name, mutate := range map[string]func(*ScheduledIPSelection){
		"generation_replaced": func(s *ScheduledIPSelection) { s.ActiveGeneration++ },
		"schedule_disabled":   func(s *ScheduledIPSelection) { s.Interval = 0 },
		"peer_stopped":        func(s *ScheduledIPSelection) { s.PeerRunning = false },
		"policy_blocked":      func(s *ScheduledIPSelection) { s.Blocked = true },
		"unconfigured":        func(s *ScheduledIPSelection) { s.Candidates = []string{"[2001:db8::1]:51821"} },
		"malformed_active":    func(s *ScheduledIPSelection) { s.Current = "invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			s := base
			mutate(&s)
			if d := SelectScheduledIP(s); d.Index != -1 || d.EntropyFailure || d.EntropySuccess {
				t.Fatalf("invalid authority selected endpoint: %+v", d)
			}
		})
	}
	s := base
	s.HasSession = false
	if d := SelectScheduledIP(s); d.Index != -1 || d.Status != "no_session" {
		t.Fatalf("missing session: %+v", d)
	}
	s = base
	s.Candidates = append(append([]string(nil), base.Candidates...), "[2001:db8::3]:51820")
	s.Entropy = unreachableEntropy{}
	if d := SelectScheduledIP(s); d.Index != -1 || !d.EntropyFailure || d.Status != "failed_entropy" {
		t.Fatalf("entropy fail-closed: %+v", d)
	}
}

func TestV11272ScheduledIPOutageAccounting(t *testing.T) {
	s := SchedulerState{IpHopLastResult: "idle"}
	s.ApplyIPSelection(ScheduledDecision{Index: -1, Status: "failed_entropy", EntropyFailure: true})
	s.ApplyIPSelection(ScheduledDecision{Index: -1, Status: "failed_entropy", EntropyFailure: true})
	if s.IpHopFailures != 1 || !s.IpHopEntropyOutage {
		t.Fatalf("outage double-counted: %+v", s)
	}
	s.ApplyIPSelection(ScheduledDecision{Index: -1, Status: "no_session"})
	if !s.IpHopEntropyOutage || s.IpHopFailures != 1 {
		t.Fatalf("neutral selection altered outage: %+v", s)
	}
	s.ApplyIPSelection(ScheduledDecision{Index: 2, EntropySuccess: true})
	if s.IpHopEntropyOutage || s.IpHopFailures != 1 || s.IpHopAttempts != 0 {
		t.Fatalf("selection was mistaken for a network hop: %+v", s)
	}
}
