// SPDX-License-Identifier: Apache-2.0

package mobilityengine

import (
	"strings"
	"testing"
	"time"
)

// V11.271: a selection observed under a stale scheduler generation must
// never be promoted into a new encrypted hop, including after re-enabling
// the identical policy interval. Core, not the adapter, makes this decision.
func TestV11271PortGenerationAdmission(t *testing.T) {
	base := PortHopStart{
		Index: 1, Current: "192.0.2.10:51820",
		Candidates: []string{"192.0.2.10:51820", "192.0.2.10:51821"},
		Running:    true, HasSession: true, Scheduled: true,
		HasPortGeneration: true, RequestedPortGeneration: 19, CurrentPortGeneration: 19,
		HopInterval: 30 * time.Second,
	}
	if err := ValidatePortHopStart(base); err != nil {
		t.Fatalf("current scheduled port grant denied: %v", err)
	}
	cases := []struct {
		name string
		edit func(*PortHopStart)
	}{
		{"stale after disable and reenable", func(s *PortHopStart) { s.CurrentPortGeneration = 21 }},
		{"disabled", func(s *PortHopStart) { s.HopInterval = 0 }},
		{"no generation grant", func(s *PortHopStart) { s.HasPortGeneration = false }},
		{"conflicting auto interval", func(s *PortHopStart) { s.AutoInterval = time.Minute }},
		{"conflicting auto grant", func(s *PortHopStart) { s.HasAutoGeneration = true }},
		{"manual cannot borrow grant", func(s *PortHopStart) { s.Scheduled = false }},
		{"no session", func(s *PortHopStart) { s.HasSession = false }},
		{"unconfigured target", func(s *PortHopStart) { s.Index = 9 }},
		{"different server IP", func(s *PortHopStart) { s.Candidates[1] = "192.0.2.11:51821" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := base
			s.Candidates = append([]string(nil), base.Candidates...)
			tc.edit(&s)
			if err := ValidatePortHopStart(s); err == nil {
				t.Fatal("outdated or invalid port grant accepted")
			}
		})
	}
}

func TestV11271AutoPortGrantCannotImpersonateScheduledGrant(t *testing.T) {
	base := PortHopStart{
		Index: 1, Current: "[2001:db8::1]:51820",
		Candidates: []string{"[2001:db8::1]:51820", "[2001:db8::1]:51821"},
		Running:    true, HasSession: true, Scheduled: true, HasAutoGeneration: true,
		RequestedAutoGeneration: 42, CurrentAutoGeneration: 42,
		AutoInterval: time.Minute,
	}
	if err := ValidatePortHopStart(base); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*PortHopStart){
		func(s *PortHopStart) { s.CurrentAutoGeneration++ },
		func(s *PortHopStart) { s.AutoInterval = 0 },
		func(s *PortHopStart) { s.HopInterval = time.Minute },
		func(s *PortHopStart) { s.HasPortGeneration = true },
	} {
		s := base
		change(&s)
		if err := ValidatePortHopStart(s); err == nil {
			t.Fatal("invalid automatic grant accepted")
		}
	}
	manual := base
	manual.Scheduled = false
	manual.HasAutoGeneration = false
	manual.AutoInterval = 0
	if err := ValidatePortHopStart(manual); err != nil {
		t.Fatal("independent manual admission must work while schedulers disabled: ", err)
	}
	manual.AutoInterval = time.Minute
	if err := ValidatePortHopStart(manual); err == nil || !strings.Contains(err.Error(), "manual hop") {
		t.Fatalf("manual request raced with auto schedule: %v", err)
	}
}
