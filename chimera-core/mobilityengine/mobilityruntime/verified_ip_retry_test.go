// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

import (
	"testing"
	"time"
)

func TestV11233VerifiedIPRetrySelectionAndCooldown(t *testing.T) {
	pool := []string{"192.0.2.1:5000", "192.0.2.1:5001", "198.51.100.2:5000", "203.0.113.3:6000"}
	now := time.Unix(9000, 0)
	var s SchedulerState
	s.ConfigureVerifiedIPFailover(true, 0, now)
	if index := s.VerifiedIPRetryCandidate(now.Add(29*time.Second), 30*time.Second, 0, pool[0], pool, true); index != -1 {
		t.Fatalf("cooldown accepted retry: %d", index)
	}
	if index := s.VerifiedIPRetryCandidate(now.Add(30*time.Second), 30*time.Second, 0, pool[0], pool, false); index != -1 {
		t.Fatalf("ineligible retry accepted: %d", index)
	}
	at := now.Add(30 * time.Second)
	if got := s.VerifiedIPRetryCandidate(at, 30*time.Second, 0, pool[0], pool, true); got != 2 {
		t.Fatalf("expected first different IP, got %d", got)
	}
	if !s.IpLastAttempt.Equal(now) || s.IpRetryCursor != 0 {
		t.Fatalf("selection alone mutated state: %+v", s)
	}
	s.RecordVerifiedIPRetryStart(2, at)
	if index := s.VerifiedIPRetryCandidate(at.Add(5*time.Second), 30*time.Second, 0, pool[0], pool, true); index != -1 {
		t.Fatalf("successful probe start did not arm cooldown: %d", index)
	}
	if got := s.VerifiedIPRetryCandidate(at.Add(30*time.Second), 30*time.Second, 0, pool[0], pool, true); got != 3 {
		t.Fatalf("cursor did not advance to next IP: %d", got)
	}
}

func TestV11233VerifiedIPRetryInvalidCursorAndOperatorReset(t *testing.T) {
	pool := []string{"192.0.2.1:1000", "198.51.100.2:1000"}
	var s SchedulerState
	s.IpRetryCursor = 99
	if got := s.VerifiedIPRetryCandidate(time.Unix(100, 0), 30*time.Second, 0, pool[0], pool, true); got != 1 {
		t.Fatalf("invalid cursor did not fall back: %d", got)
	}
	s.ResetVerifiedIPCursor(1)
	s.DisableIPScheduler()
	if s.IpRetryCursor != 1 || s.IpHopInterval != 0 {
		t.Fatal("operator reset not applied")
	}
	at := time.Unix(200, 0)
	s.ConfigureVerifiedIPFailover(false, 0, at)
	if s.IpRetryCursor != 1 || !s.IpLastAttempt.Equal(at) {
		t.Fatalf("disable reset cursor unexpectedly: %+v", s)
	}
}
