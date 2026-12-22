// SPDX-License-Identifier: Apache-2.0

package mobilityengine

import (
	"testing"
	"time"
)

func TestStateDeepCopiesAndTransitions(t *testing.T) {
	var s State
	src := []string{"127.0.0.1:1111", "127.0.0.1:2222"}
	now := time.Now()
	s.ConfigurePool(src, src[1], now)
	if s.Selected != 1 || s.Failover || s.IPVerified || !s.LastSwitch.Equal(now) {
		t.Fatalf("bad configuration: %+v", s)
	}
	src[1] = "corrupted"
	if s.Candidates[1] != "127.0.0.1:2222" {
		t.Fatal("candidate alias escaped core")
	}
	s.ObservedEndpoint("127.0.0.1:1111")
	if s.Selected != 0 {
		t.Fatalf("observed=%d", s.Selected)
	}
	s.RecordSwitch(1, now.Add(time.Second))
	if s.Selected != 1 || s.Switches != 1 || !s.LastSwitch.Equal(now.Add(time.Second)) {
		t.Fatal("switch not recorded")
	}
	s.ObservedEndpoint("127.0.0.1:9999")
	if s.Selected != -1 {
		t.Fatal("unknown authenticated endpoint should not match a pool entry")
	}
}
