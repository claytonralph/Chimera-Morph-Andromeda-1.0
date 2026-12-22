// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"testing"
	"time"
)

func v100Input(at time.Time, seq uint64, condition V99Condition) V100Input {
	return V100Input{Sequence: seq, At: at, Class: 2, Origin: V99Synthetic, Condition: condition}
}

func TestV100BoundedTimelineAndClockChecks(t *testing.T) {
	start := time.Unix(1800000100, 0)
	now := start
	var net V75NetworkID
	net[0] = 98
	h, err := newV93Hub(V93Scope{Network: net, Epoch: 98}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	fusion, _ := NewV932Fusion(h)
	trial, _ := NewV89SurvivalTrial(net, 98)
	planner, err := NewV98Planner(fusion, trial, nil)
	if err != nil {
		t.Fatal(err)
	}
	evaluator, _ := NewV99Evaluator(h.scope)
	c, err := NewV100Coordinator(planner, evaluator)
	if err != nil {
		t.Fatal(err)
	}
	stale := v100Input(now.Add(31*time.Second), 1, V99Unknown)
	if _, err := c.Step(v94Authority(), stale); !errors.Is(err, ErrV100Rejected) {
		t.Fatal("accepted stale sensor input")
	}
	future := v100Input(now.Add(-time.Millisecond), 1, V99Unknown)
	if _, err := c.Step(v94Authority(), future); !errors.Is(err, ErrV100Rejected) {
		t.Fatal("accepted future sensor input")
	}
	if c.Summary().Total != 0 {
		t.Fatal("invalid timeline mutated state")
	}
	for i := uint64(1); i <= V100MaxHistory+20; i++ {
		now = start.Add(time.Duration(i) * 100 * time.Millisecond)
		if err := h.ObserveLocal(V93Socket, V93Input{Scope: h.scope, Sequence: i, Signal: V93SendAccepted}); err != nil {
			t.Fatal(err)
		}
		in := v100Input(now, i, V99Unknown)
		if _, err := c.Step(v94Authority(), in); err != nil {
			t.Fatalf("sample %d: %v", i, err)
		}
	}
	if len(c.History()) != V100MaxHistory || c.Summary().Total != V100MaxHistory+20 {
		t.Fatal("bounded history or total incorrect")
	}
}

func TestV100ClockAdvanceWithoutNewMeasurementsCannotFabricateSamples(t *testing.T) {
	now := time.Unix(1800000500, 0)
	var network V75NetworkID
	network[0] = 91
	h, err := newV93Hub(V93Scope{Network: network, Epoch: 91}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	f, _ := NewV932Fusion(h)
	trial, _ := NewV89SurvivalTrial(network, 91)
	p, _ := NewV98Planner(f, trial, nil)
	ev, _ := NewV99Evaluator(h.scope)
	c, _ := NewV100Coordinator(p, ev)
	if _, err := c.Step(v94Authority(), v100Input(now, 1, V99Unknown)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if _, err := c.Step(v94Authority(), v100Input(now, 2, V99Unknown)); !errors.Is(err, ErrV100Rejected) {
		t.Fatal("elapsed time alone fabricated evidence", err)
	}
	if c.Summary().Total != 1 {
		t.Fatal("duplicate scenario scored")
	}
	if err := h.ObserveLocal(V93Socket, V93Input{Scope: h.scope, Sequence: 1, Signal: V93SendAccepted}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Step(v94Authority(), v100Input(now, 2, V99Unknown)); err != nil {
		t.Fatal("fresh sensor", err)
	}
}
