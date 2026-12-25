// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
	"time"
)

// A production clock advances between calls; a research coordinator must not
// require independently captured instants to be byte-for-byte equal.
func TestV1003CoordinatorAcceptsMonotonicRealClock(t *testing.T) {
	var network V75NetworkID
	network[0] = 0x77
	scope := V93Scope{Network: network, Epoch: 37}
	hub, err := NewV93Hub(scope)
	if err != nil {
		t.Fatal(err)
	}
	fusion, err := NewV932Fusion(hub)
	if err != nil {
		t.Fatal(err)
	}
	trial, err := NewV89SurvivalTrial(network, scope.Epoch)
	if err != nil {
		t.Fatal(err)
	}
	planner, err := NewV98Planner(fusion, trial, nil)
	if err != nil {
		t.Fatal(err)
	}
	evaluator, err := NewV99Evaluator(scope)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := NewV100Coordinator(planner, evaluator)
	if err != nil {
		t.Fatal(err)
	}
	if err := hub.ObserveLocal(V93Socket, V93Input{Scope: scope, Sequence: 1, Signal: V93SendAccepted}); err != nil {
		t.Fatal(err)
	}
	input := V100Input{Sequence: 1, At: time.Now().Add(1 * time.Second), Class: 2, Origin: V99Synthetic, Condition: V99Unknown}
	if _, err := coordinator.Step(v94Authority(), input); err != nil {
		t.Fatalf("fresh evidence with a normal advancing clock was rejected: %v", err)
	}
}

// Clock-rewind attempts after a successful snapshot must fail even if no new
// observations were added between snapshots.
func TestV1003SnapshotRejectsClockRollbackWithoutNewEvents(t *testing.T) {
	now := time.Unix(1800000000, 0)
	var network V75NetworkID
	network[0] = 0x78
	h, err := newV93Hub(V93Scope{Network: network, Epoch: 38}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Snapshot(); err != nil {
		t.Fatal(err)
	}
	now = now.Add(-time.Second)
	if _, err := h.Snapshot(); err != ErrV93Clock {
		t.Fatalf("clock rewind was accepted after an earlier snapshot: %v", err)
	}
}
