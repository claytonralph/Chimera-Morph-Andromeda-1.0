// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"testing"
	"time"
)

// These cases exercise invariants missing in the original V10.0 release.
func TestV100DebugNoRescoreOnEvidenceExpiry(t *testing.T) {
	now := time.Unix(1801000000, 0)
	var net V75NetworkID
	net[0] = 96
	h, err := newV93Hub(V93Scope{Network: net, Epoch: 96}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	f, _ := NewV932Fusion(h)
	tr, _ := NewV89SurvivalTrial(net, 96)
	p, _ := NewV98Planner(f, tr, nil)
	ev, _ := NewV99Evaluator(h.scope)
	c, err := NewV100Coordinator(p, ev)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ObserveLocal(V93Socket, V93Input{Scope: h.scope, Sequence: 1, Signal: V93SendAccepted}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Step(v94Authority(), v100Input(now, 1, V99Unknown)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(V93Freshness + time.Second)
	if _, err := c.Step(v94Authority(), v100Input(now, 2, V99Unknown)); !errors.Is(err, ErrV100Rejected) {
		t.Fatalf("expiring an observation without new evidence created a second score: %v", err)
	}
	if c.Summary().Total != 1 {
		t.Fatal("expired evidence increased score")
	}
}

func TestV100DebugUntrustedHintsNotFreshEvidence(t *testing.T) {
	now := time.Unix(1802000000, 0)
	var net V75NetworkID
	net[0] = 70
	h, err := newV93Hub(V93Scope{Network: net, Epoch: 70}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	fusion, _ := NewV932Fusion(h)
	trial, _ := NewV89SurvivalTrial(net, 70)
	planner, _ := NewV98Planner(fusion, trial, nil)
	evaluator, _ := NewV99Evaluator(h.scope)
	c, err := NewV100Coordinator(planner, evaluator)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Step(v94Authority(), v100Input(now, 1, V99Unknown)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if err := h.ObserveNetworkHint(V93Input{Scope: h.scope, Sequence: 1, Signal: V93NetworkSizeHint, Value: 1232}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Step(v94Authority(), v100Input(now, 2, V99Unknown)); !errors.Is(err, ErrV100Rejected) {
		t.Fatalf("untrusted hint scored: %v", err)
	}
}
