// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package sessiondiagnostics

//lint:file-ignore SA1012 these tests pass nil contexts on purpose to prove they are rejected

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	c "chimera.dev/contracts"
	d "chimera.dev/controller/telemetry/diagnostics"
)

type fixtureSource struct {
	events     []c.Event
	state      c.State
	generation c.Generation
	failure    error
	calls      int
}

func (s *fixtureSource) Observe(ctx context.Context, collect func(context.Context, c.Generation, c.ObservationSource) error) error {
	s.calls++
	if s.failure != nil {
		return s.failure
	}
	return collect(ctx, s.generation, s)
}
func (s *fixtureSource) Capabilities() c.Capabilities {
	return c.Capabilities{Supported: c.CapabilityEvents}
}
func (s *fixtureSource) Events(_ context.Context, _ c.Generation, after uint64) ([]c.Event, error) {
	if after > uint64(len(s.events)) {
		return nil, c.ErrEventGap
	}
	return slices.Clone(s.events[after:]), nil
}
func (s *fixtureSource) Health(_ context.Context, _ c.Generation) (c.Health, error) {
	return c.Health{Generation: s.generation, State: s.state}, nil
}
func (s *fixtureSource) transition(kind c.EventKind, state c.State) {
	s.state = state
	s.events = append(s.events, c.Event{Generation: s.generation, Sequence: uint64(len(s.events) + 1), Kind: kind, State: state})
}

func TestObservationReportsOnlyCanonicalChanges(t *testing.T) {
	src := &fixtureSource{generation: 1}
	src.transition(c.EventStarted, c.StateInitialised)
	var states []string
	o, err := New(src, func(s string) { states = append(states, s) })
	if err != nil {
		t.Fatal(err)
	}
	o.Sample(t.Context())
	o.Sample(t.Context())
	src.failure = errors.New("private diagnostic information")
	o.Sample(t.Context())
	o.Sample(t.Context())
	src.failure = nil
	o.Sample(t.Context())
	src.transition(c.EventStopped, c.StateDisconnected)
	o.Final(true)
	if !slices.Equal(states, []string{"initialising", "unavailable", "initialising", "disconnected"}) {
		t.Fatal(states)
	}
	var buf bytes.Buffer
	if err = o.WriteBundle(&buf); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ValidateAndRepackBundle(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte("private diagnostic information")) {
		t.Fatal("raw error in bundle")
	}
}

func TestObservationCancellationAndMissingSource(t *testing.T) {
	var absent *fixtureSource
	if _, err := New(absent, nil); err == nil {
		t.Fatal("typed nil source accepted")
	}
	src := &fixtureSource{generation: 1}
	src.transition(c.EventStarted, c.StateInitialised)
	reports := 0
	o, err := New(src, func(string) { reports++ })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	o.Sample(ctx)
	o.Sample(nil)
	if src.calls != 0 || reports != 0 {
		t.Fatal("cancelled observation admitted")
	}
	o.Sample(t.Context())
	src.transition(c.EventStopped, c.StateDisconnected)
	o.Final(false)
	if src.calls != 2 || reports != 1 {
		t.Fatal(src.calls, reports)
	}
	snap, err := o.collector.Snapshot()
	if err != nil || string(snap.State) != "disconnected" {
		t.Fatal(snap, err)
	}
}
