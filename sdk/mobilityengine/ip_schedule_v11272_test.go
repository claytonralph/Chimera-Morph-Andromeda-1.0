// SPDX-License-Identifier: Apache-2.0

package mobilityengine

import (
	"testing"
	"time"
)

func TestV11272IPScheduleAdmission(t *testing.T) {
	base := IPSchedule{Interval: 30 * time.Second, Current: "192.0.2.1:51820", Candidates: []string{"192.0.2.1:51820", "192.0.2.1:51821", "192.0.2.2:51820"}}
	if err := ValidateIPSchedule(base); err != nil {
		t.Fatalf("expected configured alternate IP: %v", err)
	}
	for name, mutate := range map[string]func(*IPSchedule){
		"relay_only":       func(s *IPSchedule) { s.RelayOnly = true },
		"roaming_disabled": func(s *IPSchedule) { s.DisableRoaming = true },
		"failover":         func(s *IPSchedule) { s.Failover = true },
		"verified":         func(s *IPSchedule) { s.VerifiedIP = true },
		"pending":          func(s *IPSchedule) { s.ProbePending = true },
		"hop_inflight":     func(s *IPSchedule) { s.HopInFlight = true },
		"port_schedule":    func(s *IPSchedule) { s.HopInterval = time.Minute },
		"auto_schedule":    func(s *IPSchedule) { s.AutoInterval = time.Minute },
		"no_ip":            func(s *IPSchedule) { s.Candidates = []string{"192.0.2.1:51821"} },
		"invalid_interval": func(s *IPSchedule) { s.Interval = 5 * time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			s := base
			mutate(&s)
			if err := ValidateIPSchedule(s); err == nil {
				t.Fatalf("accepted unsafe schedule: %+v", s)
			}
		})
	}
	base.Interval = 0
	base.RelayOnly = true
	base.Candidates = nil
	if err := ValidateIPSchedule(base); err != nil {
		t.Fatalf("must allow disabling conflicting policy: %v", err)
	}
}
