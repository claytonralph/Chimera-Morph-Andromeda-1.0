// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package faultlab

//lint:file-ignore SA1012 these tests pass nil contexts on purpose to prove they are rejected

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

var anchor = time.Unix(1700000000, 0).UTC()

func noop(time.Time) error { return nil }
func TestScenarioOrderAndReplay(t *testing.T) {
	run := func() ([]Record, []time.Time) {
		var seen []time.Time
		f := func(at time.Time) error { seen = append(seen, at); return nil }
		trace, err := Run(context.Background(), anchor, []Step{{0, "first", f}, {0, "second", f}, {24 * time.Hour, "last", f}})
		if err != nil {
			t.Fatal(err)
		}
		return trace, seen
	}
	a, at := run()
	b, bt := run()
	if !reflect.DeepEqual(a, b) || !reflect.DeepEqual(at, bt) || len(a) != 3 || a[1].Name != "second" || !at[2].Equal(anchor.Add(24*time.Hour)) {
		t.Fatal(a, at, b, bt)
	}
}
func TestInvalidScenarioHasNoSideEffects(t *testing.T) {
	calls := 0
	action := func(time.Time) error { calls++; return nil }
	first := Step{0, "valid", action}
	for _, script := range [][]Step{nil, {{-time.Second, "negative", action}}, {first, {0, "", action}}, {first, {0, "nil", nil}}, {first, {MaxSpan + 1, "too-long", action}}, {{time.Second, "later", action}, first}, make([]Step, MaxSteps+1)} {
		trace, err := Run(context.Background(), anchor, script)
		if !errors.Is(err, ErrScenario) || len(trace) != 0 || calls != 0 {
			t.Fatal(err, len(trace), calls)
		}
	}
	if _, err := Run(nil, anchor, []Step{first}); !errors.Is(err, ErrScenario) {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), time.Time{}, []Step{first}); !errors.Is(err, ErrScenario) {
		t.Fatal(err)
	}
}
func TestFailureStopsAndPreservesCause(t *testing.T) {
	cause := errors.New("expected test failure")
	trace, err := Run(context.Background(), anchor, []Step{{0, "ok", noop}, {1, "fail", func(time.Time) error { return cause }}, {2, "unreachable", func(time.Time) error { t.Fatal("ran after failure"); return nil }}})
	var e *StepError
	if !errors.Is(err, cause) || !errors.As(err, &e) || e.Index != 1 || e.Name != "fail" || len(trace) != 2 || !trace[0].Passed || trace[1].Passed {
		t.Fatal(err, trace)
	}
}
func TestCancellationBetweenSteps(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	trace, err := Run(ctx, anchor, []Step{{0, "cancel", func(time.Time) error { cancel(); return nil }}, {1, "unreachable", func(time.Time) error { t.Fatal("ran after cancel"); return nil }}})
	if !errors.Is(err, context.Canceled) || len(trace) != 1 || !trace[0].Passed {
		t.Fatal(err, trace)
	}
	trace, err = Run(ctx, anchor, []Step{{0, "cancelled", noop}})
	if !errors.Is(err, context.Canceled) || len(trace) != 0 {
		t.Fatal(err, trace)
	}
}
func TestScriptSnapshot(t *testing.T) {
	script := []Step{{0, "mutate", nil}, {1, "original", noop}}
	script[0].Do = func(time.Time) error { script[1].Name = "changed"; script[1].Do = nil; return nil }
	trace, err := Run(context.Background(), anchor, script)
	if err != nil || len(trace) != 2 || trace[1].Name != "original" {
		t.Fatal(err, trace)
	}
}
