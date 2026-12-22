// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

import (
	"testing"
	"time"
)

func TestV11289AutomaticEndpointAdmission(t *testing.T) {
	now := time.Unix(10000, 0)
	pool := []string{"192.0.2.10:1111", "192.0.2.10:1112", "198.51.100.10:1111"}
	initial := EndpointFailoverSnapshot{Now: now, LastSwitch: now.Add(-31 * time.Second),
		RetryCount: 3, TimersActive: true, FailoverEnabled: true,
		Selected: 0, Current: pool[0], Candidates: pool}
	if got := SelectAutomaticEndpointFailover(initial); got != 2 {
		t.Fatalf("different-IP preference: %d", got)
	}
	cases := map[string]func(*EndpointFailoverSnapshot){
		"low retry":            func(s *EndpointFailoverSnapshot) { s.RetryCount = 2 },
		"timers off":           func(s *EndpointFailoverSnapshot) { s.TimersActive = false },
		"recent authenticated": func(s *EndpointFailoverSnapshot) { s.RecentAuthenticated = true },
		"not opted in":         func(s *EndpointFailoverSnapshot) { s.FailoverEnabled = false },
		"verified IP mode":     func(s *EndpointFailoverSnapshot) { s.VerifiedIPEnabled = true },
		"probing":              func(s *EndpointFailoverSnapshot) { s.ProbePending = true },
		"port scheduling":      func(s *EndpointFailoverSnapshot) { s.PortHopInterval = time.Minute },
		"IP scheduling":        func(s *EndpointFailoverSnapshot) { s.IPHopInterval = time.Minute },
		"cooldown":             func(s *EndpointFailoverSnapshot) { s.LastSwitch = now.Add(-29 * time.Second) },
		"one destination":      func(s *EndpointFailoverSnapshot) { s.Candidates = s.Candidates[:1] },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			s := initial
			change(&s)
			if got := SelectAutomaticEndpointFailover(s); got != -1 {
				t.Fatalf("inadmissible policy selected %d", got)
			}
		})
	}
	if got := SelectAutomaticEndpointFailover(EndpointFailoverSnapshot{Now: now, LastSwitch: now.Add(-30 * time.Second), RetryCount: 3, TimersActive: true, FailoverEnabled: true, Selected: 0, Current: pool[0], Candidates: pool}); got != 2 {
		t.Fatalf("cooldown boundary: %d", got)
	}
}

func TestV11289VerifiedIPAdmissionAndCooldown(t *testing.T) {
	now := time.Unix(10000, 0)
	pool := []string{"192.0.2.10:1111", "192.0.2.10:2222", "198.51.100.10:1111"}
	var state SchedulerState
	state.IpLastAttempt = now.Add(-30 * time.Second)
	initial := VerifiedIPFailoverSnapshot{Now: now, RetryCount: 3, TimersActive: true, VerifiedIPEnabled: true, Selected: 0, Current: pool[0], Candidates: pool}
	if got := state.SelectVerifiedIPFailover(initial); got != 2 {
		t.Fatalf("expected other IP: %d", got)
	}
	cases := map[string]func(*VerifiedIPFailoverSnapshot){
		"few retries":                   func(s *VerifiedIPFailoverSnapshot) { s.RetryCount = 2 },
		"timers off":                    func(s *VerifiedIPFailoverSnapshot) { s.TimersActive = false },
		"fresh authentication":          func(s *VerifiedIPFailoverSnapshot) { s.RecentAuthenticated = true },
		"disabled":                      func(s *VerifiedIPFailoverSnapshot) { s.VerifiedIPEnabled = false },
		"conflicting endpoint failover": func(s *VerifiedIPFailoverSnapshot) { s.FailoverEnabled = true },
		"port schedule":                 func(s *VerifiedIPFailoverSnapshot) { s.PortHopInterval = time.Minute },
		"IP schedule":                   func(s *VerifiedIPFailoverSnapshot) { s.IPHopInterval = time.Minute },
		"probe":                         func(s *VerifiedIPFailoverSnapshot) { s.ProbePending = true },
		"missing endpoint":              func(s *VerifiedIPFailoverSnapshot) { s.Current = "" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			s := initial
			change(&s)
			if got := state.SelectVerifiedIPFailover(s); got != -1 {
				t.Fatalf("inadmissible IP selected %d", got)
			}
		})
	}
	s := initial
	s.VerifiedIPEnabled = false
	s.AutoInterval = time.Minute
	if got := state.SelectVerifiedIPFailover(s); got != 2 {
		t.Fatalf("auto mobility should authorize: %d", got)
	}
	state.IpLastAttempt = now.Add(-29 * time.Second)
	if got := state.SelectVerifiedIPFailover(initial); got != -1 {
		t.Fatalf("cooldown violated: %d", got)
	}
}
