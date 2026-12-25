// SPDX-License-Identifier: Apache-2.0

package sessiondiag

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	h "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/telemetry/connectionhealth"
	d "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/telemetry/diagnostics"
	"testing"
	"time"
)

type source struct {
	events              []c.Event
	health              c.Health
	eventErr, healthErr error
	onHealth            func(*source)
	unsupported         bool
	calls               int
}

func (s *source) Capabilities() c.Capabilities {
	if s.unsupported {
		return c.Capabilities{}
	}
	return c.Capabilities{Supported: c.CapabilityEvents}
}
func (s *source) Events(_ context.Context, _ c.Generation, after uint64) ([]c.Event, error) {
	s.calls++
	if s.eventErr != nil {
		return nil, s.eventErr
	}
	if after > uint64(len(s.events)) {
		return nil, c.ErrEventGap
	}
	return append([]c.Event(nil), s.events[after:]...), nil
}
func (s *source) Health(_ context.Context, _ c.Generation) (c.Health, error) {
	s.calls++
	v := s.health
	if s.onHealth != nil {
		s.onHealth(s)
	}
	return v, s.healthErr
}
func startSource(g c.Generation) *source {
	return &source{events: []c.Event{{Generation: g, Sequence: 1, Kind: c.EventStarted, State: c.StateInitialised}}, health: c.Health{Generation: g, State: c.StateInitialised}}
}
func (s *source) transition(kind c.EventKind, state c.State) {
	s.events = append(s.events, c.Event{Generation: s.health.Generation, Sequence: uint64(len(s.events) + 1), Kind: kind, State: state})
	s.health.State = state
}
func TestCollectorDiscardsSampleAcrossTransition(t *testing.T) {
	o, e := NewCollector(h.Config{Freshness: time.Minute, RequiredSuccesses: 1}, 32)
	must(t, e)
	src := startSource(1)
	src.health.State = c.StateVerifiedDataplane
	src.onHealth = func(s *source) { s.onHealth = nil; s.transition(c.EventHealthChanged, c.StateRecovering) }
	must(t, o.Observe(t.Context(), 1, src))
	v, e := o.Snapshot()
	must(t, e)
	if v.State != h.Recovering {
		t.Fatal(v)
	}
	src.transition(c.EventHealthChanged, c.StateReboundUnverified)
	must(t, o.Observe(t.Context(), 1, src))
	v, e = o.Snapshot()
	must(t, e)
	if v.State != h.Degraded {
		t.Fatal(v)
	}
	src.transition(c.EventStopped, c.StateDisconnected)
	must(t, o.Observe(t.Context(), 1, src))
	v, e = o.Snapshot()
	must(t, e)
	if v.State != h.Disconnected {
		t.Fatal(v)
	}
	must(t, o.Observe(t.Context(), 2, startSource(2)))
	v, e = o.Snapshot()
	must(t, e)
	if v.Scope.Generation != 2 || v.State != h.Initialising {
		t.Fatal(v)
	}
	if e = o.Observe(t.Context(), 1, src); !errors.Is(e, h.ErrScope) {
		t.Fatal(e)
	}
}
func TestCollectorPollGapInvalidatesExistingProbeAndRedacts(t *testing.T) {
	m, s, now := lab(t)
	must(t, m.Authenticate(s, now))
	for i := 0; i < 2; i++ {
		ticket, e := m.IssueProbe(s, now)
		must(t, e)
		must(t, m.CompleteProbe(ticket, h.Success, now))
	}
	state(t, m, now, h.Operational)
	src := startSource(1)
	src.eventErr = errors.New("private-key-should-never-leak")
	if e := m.Poll(t.Context(), 1, src); !errors.Is(e, ErrEvidence) {
		t.Fatal(e)
	}
	if _, e := m.Read(time.Now()); !errors.Is(e, ErrEvidence) {
		t.Fatal(e)
	}
	var buf bytes.Buffer
	must(t, m.WriteBundle(&buf))
	z, e := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	must(t, e)
	r, e := z.File[0].Open()
	must(t, e)
	defer r.Close()
	var v d.Snapshot
	must(t, json.NewDecoder(r).Decode(&v))
	last := v.Events[len(v.Events)-1]
	if last.Kind != d.BackendDegraded || last.Reason != d.Unavailable {
		t.Fatal(last)
	}
	raw, err := json.Marshal(v)
	must(t, err)
	if bytes.Contains(raw, []byte("private-key-should-never-leak")) {
		t.Fatal("leak")
	}
	if e := m.Poll(t.Context(), 1, startSource(1)); !errors.Is(e, ErrEvidence) {
		t.Fatal(e)
	}
	_, e = m.Begin(2, time.Now())
	must(t, e)
	must(t, m.Poll(t.Context(), 2, startSource(2)))
}
func TestCollectorRejectsMalformedAndUnstableEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*source)
	}{
		{"missing-start", func(s *source) { s.events = nil }},
		{"stop-without-start", func(s *source) { s.events[0].Kind = c.EventStopped; s.events[0].State = c.StateDisconnected }},
		{"wrong-event-generation", func(s *source) { s.events[0].Generation = 2 }},
		{"wrong-health-generation", func(s *source) { s.health.Generation = 2 }},
		{"wrong-sequence", func(s *source) { s.events[0].Sequence = 3 }},
		{"unsupported", func(s *source) { s.unsupported = true }},
		{"health-error", func(s *source) { s.healthErr = errors.New("private") }},
		{"unstable", func(s *source) {
			s.onHealth = func(s *source) { s.transition(c.EventHealthChanged, c.StateAuthenticated) }
		}},
		{"excess-events", func(s *source) { s.events = make([]c.Event, maxPollEvents+1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, e := NewCollector(h.Config{Freshness: time.Minute, RequiredSuccesses: 1}, 32)
			must(t, e)
			src := startSource(1)
			tc.mutate(src)
			if e = o.Observe(t.Context(), 1, src); e == nil {
				t.Fatal("invalid evidence accepted")
			}
			if _, e = o.Snapshot(); !errors.Is(e, ErrEvidence) {
				t.Fatal(e)
			}
			if src.calls > 3*maxPollAttempts {
				t.Fatal("unbounded retry")
			}
		})
	}
}
func TestCollectorCancellationAndCounters(t *testing.T) {
	o, e := NewCollector(h.Config{Freshness: time.Minute, RequiredSuccesses: 1}, 32)
	must(t, e)
	src := startSource(1)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if e = o.Observe(ctx, 1, src); !errors.Is(e, context.Canceled) || src.calls != 0 {
		t.Fatal(e, src.calls)
	}
	src.health.State = c.StateVerifiedDataplane
	src.health.LocalRXBytes = 100
	src.health.CountersAvailable = true
	must(t, o.Observe(t.Context(), 1, src))
	v, e := o.Snapshot()
	must(t, e)
	if v.State != h.Initialising || v.EvidenceFresh {
		t.Fatal(v)
	}
}

func TestWatchCancellationJoinsObservation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	entered, done := make(chan struct{}), make(chan struct{})
	release := make(chan struct{})
	observed := make(chan error, 1)
	go func() {
		defer close(done)
		_ = Watch(ctx, time.Hour, time.Hour, func(c context.Context) { close(entered); <-release; observed <- c.Err() })
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("no initial observation")
	}
	cancel()
	select {
	case <-done:
		t.Fatal("admitted observation was not joined")
	default:
	}
	close(release)
	if e := <-observed; e != nil {
		t.Fatal("lifetime cancellation interrupted observation", e)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("watch did not join")
	}
	if Watch(ctx, 0, time.Second, func(context.Context) {}) == nil {
		t.Fatal("invalid interval admitted")
	}
}
