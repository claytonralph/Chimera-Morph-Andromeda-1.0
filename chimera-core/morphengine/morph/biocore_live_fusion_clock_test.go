// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
	"time"
)

// An evidence assessment must be timestamped at the exact instant used by
// its freshness filter, not a second clock reading after the filter completes.
func TestV1002FusionAssessmentClockConsistent(t *testing.T) {
	start := time.Unix(1800000000, 0)
	now := start
	calls := 0
	advanceOnRead := false
	clock := func() time.Time {
		calls++
		if advanceOnRead {
			if calls == 1 {
				return start.Add(V93Freshness - time.Second)
			}
			return start.Add(V93Freshness + time.Second)
		}
		return now
	}
	var network V75NetworkID
	network[0] = 42
	scope := V93Scope{Network: network, Epoch: 42}
	hub, err := newV93Hub(scope, clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := hub.ObserveLocal(V93Socket, V93Input{Scope: scope, Sequence: 1, Signal: V93SendAccepted}); err != nil {
		t.Fatal(err)
	}
	calls = 0
	advanceOnRead = true
	fusion, err := NewV932Fusion(hub)
	if err != nil {
		t.Fatal(err)
	}
	got, err := fusion.Evaluate()
	if err != nil {
		t.Fatal(err)
	}
	expected := start.Add(V93Freshness - time.Second)
	if !got.AssessedAt.Equal(expected) {
		t.Fatalf("assessment time %v does not match snapshot freshness time %v", got.AssessedAt, expected)
	}
	if calls != 1 {
		t.Fatalf("fusion read clock %d times, expected one consistent snapshot", calls)
	}
	if !got.LocalAccepted || got.RecentEvents != 1 {
		t.Fatalf("fresh event lost: %+v", got)
	}
}

func TestV1002ExpiredSnapshotHasConsistentAssessmentTime(t *testing.T) {
	start := time.Unix(1800000000, 0)
	now := start
	var network V75NetworkID
	network[0] = 43
	scope := V93Scope{Network: network, Epoch: 43}
	hub, err := newV93Hub(scope, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := hub.ObserveLocal(V93Socket, V93Input{Scope: scope, Sequence: 1, Signal: V93SendAccepted}); err != nil {
		t.Fatal(err)
	}
	now = start.Add(V93Freshness)
	snap, err := hub.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !snap.CapturedAt.Equal(now) {
		t.Fatalf("snapshot timestamp differs from filtering time: %v", snap.CapturedAt)
	}
	if len(snap.Observations) != 0 {
		t.Fatal("expired observation retained")
	}
	if snap.TrustedSequences[V93Socket] != 1 {
		t.Fatal("expired evidence erased replay high-water mark")
	}
}
