// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package lifecycle

import (
	"context"
	"errors"
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"testing"
	"time"
)

type fake struct {
	out                           Outcome
	start                         func(context.Context, c.Generation, c.Capability) error
	close                         func() error
	forget, clear, starts, closes int
}

func (f *fake) Capabilities() c.Capabilities { return c.Capabilities{Supported: c.CapabilityEvents} }
func (f *fake) Start(ctx context.Context, g c.Generation, req c.Capability) error {
	f.starts++
	if f.start != nil {
		return f.start(ctx, g, req)
	}
	f.out = Outcome{Generation: g, Active: true}
	return nil
}
func (f *fake) Stop(context.Context, c.Generation) error { return errors.New("unexpected Stop") }
func (f *fake) Close(context.Context) error {
	f.closes++
	if f.close != nil {
		return f.close()
	}
	f.out.Active = false
	return f.out.CleanupError
}
func (f *fake) Outcome() Outcome { return f.out }
func (f *fake) ForgetInput()     { f.forget++ }
func (f *fake) ClearDetail()     { f.clear++; f.out.Detail = nil }
func (f *fake) Health(_ context.Context, g c.Generation) (c.Health, error) {
	if g != f.out.Generation {
		return c.Health{}, c.ErrStaleGeneration
	}
	return c.Health{Generation: g, State: c.StateInitialised}, nil
}
func (f *fake) Events(context.Context, c.Generation, uint64) ([]c.Event, error)   { return nil, nil }
func (f *fake) PeerHandshakes(context.Context, c.Generation) ([]time.Time, error) { return nil, nil }
func ownerFor(f *fake) *Owner {
	return New(func(string, string) (Attempt, c.Capability) { return f, c.CapabilityEvents }, func() Attempt { return f })
}

func TestOwnerGenerationAndObservation(t *testing.T) {
	var attempts []*fake
	o := New(func(string, string) (Attempt, c.Capability) {
		f := &fake{}
		attempts = append(attempts, f)
		return f, c.CapabilityEvents
	}, nil)
	for g := c.Generation(1); g <= 2; g++ {
		if e := o.Connect(t.Context(), "private", "test"); e != nil {
			t.Fatal(e)
		}
		if e := o.Connect(t.Context(), "other", "test"); e == nil {
			t.Fatal("duplicate")
		}
		if s := o.Snapshot(); s.Generation != g || !s.Active || !s.HasObservation {
			t.Fatal(s)
		}
		f := attempts[len(attempts)-1]
		if f.forget != 1 || f.clear != 1 {
			t.Fatal("input/detail retained")
		}
		check := func(ctx context.Context, gen c.Generation, v c.ObservationSource) error {
			if gen != g {
				t.Fatal(gen)
			}
			if _, ok := v.(c.Backend); ok {
				t.Fatal("observation exposes backend")
			}
			if _, ok := v.(Attempt); ok {
				t.Fatal("observation exposes owner")
			}
			_, e := v.Health(ctx, gen)
			return e
		}
		if e := o.Observe(t.Context(), check); e != nil {
			t.Fatal(e)
		}
		if e := o.Disconnect(); e != nil {
			t.Fatal(e)
		}
		if e := o.Observe(t.Context(), check); e != nil {
			t.Fatal(e)
		}
		if s := o.Snapshot(); s.Active || s.HasCurrent || !s.HasObservation {
			t.Fatal(s)
		}
	}
	if len(attempts) != 2 {
		t.Fatal(len(attempts))
	}
}
func TestCancelledBeforeAdmission(t *testing.T) {
	f := &fake{}
	o := ownerFor(f)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if e := o.Connect(ctx, "secret", "test"); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if f.starts != 0 || o.Snapshot().Generation != 0 {
		t.Fatal("cancelled admission acquired resources")
	}
}
func TestAdmittedCancellationPreservesOutcome(t *testing.T) {
	f := &fake{}
	o := ownerFor(f)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	failure := errors.New("real failure")
	f.start = func(_ context.Context, g c.Generation, _ c.Capability) error {
		cancel()
		f.out = Outcome{Generation: g, Detail: failure}
		return c.ErrBackendFailure
	}
	if e := o.Connect(ctx, "secret", "test"); !errors.Is(e, failure) {
		t.Fatal(e)
	}
	if s := o.Snapshot(); s.Generation != 1 || !s.HasObservation || s.Active {
		t.Fatal(s)
	}
	if f.forget != 1 || f.clear != 1 {
		t.Fatal("input/detail retained")
	}
}
func TestRefusalDoesNotReplaceObservation(t *testing.T) {
	a, b := &fake{}, &fake{}
	count := 0
	o := New(func(string, string) (Attempt, c.Capability) {
		count++
		if count == 1 {
			return a, c.CapabilityEvents
		}
		return b, c.CapabilityEvents
	}, nil)
	if e := o.Connect(t.Context(), "", "test"); e != nil {
		t.Fatal(e)
	}
	if e := o.Disconnect(); e != nil {
		t.Fatal(e)
	}
	b.start = func(context.Context, c.Generation, c.Capability) error { return c.ErrUnsupported }
	if e := o.Connect(t.Context(), "", "test"); !errors.Is(e, c.ErrUnsupported) {
		t.Fatal(e)
	}
	if s := o.Snapshot(); s.Generation != 1 || s.HasCurrent || !s.HasObservation {
		t.Fatal(s)
	}
	if b.forget != 1 {
		t.Fatal("refused input retained")
	}
}
func TestStickyFailedAdmissionAndClose(t *testing.T) {
	f := &fake{}
	o := ownerFor(f)
	failure := errors.New("cleanup uncertain")
	f.start = func(_ context.Context, g c.Generation, _ c.Capability) error {
		f.out = Outcome{Generation: g, CleanupError: c.ErrBackendFailure, Detail: failure}
		return c.ErrBackendFailure
	}
	for _, e := range []error{o.Connect(t.Context(), "", "test"), o.Connect(t.Context(), "", "test"), o.Disconnect(), o.Connect(t.Context(), "", "test")} {
		if !errors.Is(e, failure) {
			t.Fatal(e)
		}
	}
	if f.starts != 1 || f.clear != 0 || !o.Snapshot().CleanupUnconfirmed {
		t.Fatal("lost sticky ownership")
	}
}
func TestContradictoryAdmissionReadback(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  Outcome
		err  error
	}{
		{"success without admission", Outcome{}, nil},
		{"wrong generation", Outcome{Generation: 2, Active: true}, nil},
		{"failure with active owner", Outcome{Generation: 1, Active: true}, c.ErrBackendFailure},
		{"success with cleanup uncertainty", Outcome{Generation: 1, Active: true, CleanupError: c.ErrBackendFailure}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fake{}
			o := ownerFor(f)
			f.start = func(context.Context, c.Generation, c.Capability) error { f.out = tc.out; return tc.err }
			if e := o.Connect(t.Context(), "", "test"); !errors.Is(e, c.ErrBackendFailure) {
				t.Fatal(e)
			}
			if s := o.Snapshot(); !s.CleanupUnconfirmed || s.HasObservation || !s.HasCurrent {
				t.Fatal(s)
			}
			if e := o.Connect(t.Context(), "", "test"); e == nil || f.starts != 1 {
				t.Fatal("replacement permitted", e)
			}
			if e := o.Disconnect(); e == nil || f.closes != 1 {
				t.Fatal("uncertainty erased", e)
			}
		})
	}
}
func TestContradictoryCleanupReadback(t *testing.T) {
	for _, ret := range []error{nil, errors.New("unstored failure")} {
		f := &fake{}
		o := ownerFor(f)
		if e := o.Connect(t.Context(), "", "test"); e != nil {
			t.Fatal(e)
		}
		f.close = func() error {
			if ret != nil {
				f.out.Active = false
			}
			return ret
		}
		if e := o.Disconnect(); e == nil {
			t.Fatal("unconfirmed cleanup accepted")
		}
		if e := o.Connect(t.Context(), "", "test"); e == nil || f.starts != 1 {
			t.Fatal("replacement permitted", e)
		}
	}
}
func TestReleaseBeforeFirstAdmission(t *testing.T) {
	f := &fake{}
	o := ownerFor(f)
	if e := o.Disconnect(); e != nil {
		t.Fatal(e)
	}
	if f.closes != 1 || o.Snapshot().HasCurrent {
		t.Fatal("pending owner not released")
	}
}
func TestGenerationExhaustion(t *testing.T) {
	f := &fake{}
	o := ownerFor(f)
	o.generation = ^c.Generation(0)
	if e := o.Connect(t.Context(), "", "test"); !errors.Is(e, c.ErrInvalidGeneration) || f.starts != 0 {
		t.Fatal(e)
	}
}

func TestOwnerRetainsFailureWhenAdapterLosesIt(t *testing.T) {
	f := &fake{}
	o := ownerFor(f)
	failed := errors.New("cleanup failed")
	if e := o.Connect(t.Context(), "", "test"); e != nil {
		t.Fatal(e)
	}
	f.close = func() error { f.out.Active = false; f.out.CleanupError = failed; return failed }
	if e := o.Disconnect(); !errors.Is(e, failed) {
		t.Fatal(e)
	}
	f.out.CleanupError = nil
	f.close = nil
	if e := o.Disconnect(); !errors.Is(e, failed) {
		t.Fatal("lost sticky failure", e)
	}
	if e := o.Connect(t.Context(), "", "test"); !errors.Is(e, failed) || f.starts != 1 {
		t.Fatal("replacement admitted", e)
	}
	if !o.Snapshot().CleanupUnconfirmed {
		t.Fatal("missing Core cleanup evidence")
	}
}

func TestOwnerRetainsObservedCleanupFailure(t *testing.T) {
	for _, active := range []bool{false, true} {
		t.Run(map[bool]string{false: "inactive", true: "active"}[active], func(t *testing.T) {
			f := &fake{}
			o := ownerFor(f)
			if e := o.Connect(t.Context(), "", "fixture"); e != nil {
				t.Fatal(e)
			}
			failure := errors.New("later cleanup uncertainty")
			f.out.Active = active
			f.out.CleanupError = failure
			if e := o.Connect(t.Context(), "", "fixture"); !errors.Is(e, failure) {
				t.Fatal(e)
			}
			f.out.Active = false
			f.out.CleanupError = nil
			if e := o.Connect(t.Context(), "", "fixture"); !errors.Is(e, failure) || f.starts != 1 {
				t.Fatal("lost observed cleanup failure", e)
			}
			if e := o.Disconnect(); !errors.Is(e, failure) {
				t.Fatal("lost sticky failure on close", e)
			}
		})
	}
}

func TestCleanupUncertaintySurvivesEveryOwnerReadback(t *testing.T) {
	for _, path := range []string{"snapshot", "observe-before", "observe-after", "disconnect"} {
		t.Run(path, func(t *testing.T) {
			f := &fake{}
			o := ownerFor(f)
			if err := o.Connect(t.Context(), "", "fixture"); err != nil {
				t.Fatal(err)
			}
			failure := errors.New("unconfirmed cleanup during readback")
			f.out.CleanupError = failure
			switch path {
			case "snapshot":
				if !o.Snapshot().CleanupUnconfirmed {
					t.Fatal("missing failure")
				}
			case "observe-before":
				if err := o.Observe(t.Context(), func(context.Context, c.Generation, c.ObservationSource) error { f.out.CleanupError = nil; return nil }); err != nil {
					t.Fatal(err)
				}
			case "observe-after":
				f.out.CleanupError = nil
				if err := o.Observe(t.Context(), func(context.Context, c.Generation, c.ObservationSource) error {
					f.out.CleanupError = failure
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			case "disconnect":
				f.close = func() error { f.out.Active = false; f.out.CleanupError = nil; return nil }
				if err := o.Disconnect(); !errors.Is(err, failure) {
					t.Fatalf("lost pre-close failure: %v", err)
				}
			}
			f.out.Active = false
			f.out.CleanupError = nil
			if err := o.Connect(t.Context(), "", "fixture"); !errors.Is(err, failure) || f.starts != 1 {
				t.Fatalf("replacement allowed: %v, starts=%d", err, f.starts)
			}
			if err := o.Disconnect(); !errors.Is(err, failure) {
				t.Fatalf("lost failure on close: %v", err)
			}
		})
	}
}

func TestCloseWrongGenerationBlocksReplacement(t *testing.T) {
	f := &fake{}
	o := ownerFor(f)
	if err := o.Connect(t.Context(), "", "fixture"); err != nil {
		t.Fatal(err)
	}
	f.close = func() error { f.out = Outcome{Generation: 2}; return nil }
	if err := o.Disconnect(); !errors.Is(err, c.ErrStaleGeneration) {
		t.Fatalf("wrong-generation close accepted: %v", err)
	}
	if err := o.Connect(t.Context(), "", "fixture"); err == nil || f.starts != 1 {
		t.Fatalf("replacement admitted: %v", err)
	}
}

func TestObservationRejectsChangedGeneration(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(map[bool]string{false: "before", true: "during"}[after], func(t *testing.T) {
			f := &fake{}
			o := ownerFor(f)
			if err := o.Connect(t.Context(), "", "fixture"); err != nil {
				t.Fatal(err)
			}
			called := false
			if !after {
				f.out.Generation = 2
			}
			err := o.Observe(t.Context(), func(context.Context, c.Generation, c.ObservationSource) error {
				called = true
				f.out.Generation = 2
				return nil
			})
			if !errors.Is(err, c.ErrStaleGeneration) || called != after {
				t.Fatal(err, called)
			}
			f.out.Generation = 1
			f.out.Active = false
			if err := o.Connect(t.Context(), "", "fixture"); !errors.Is(err, c.ErrStaleGeneration) || f.starts != 1 {
				t.Fatal(err, f.starts)
			}
			if err := o.Disconnect(); !errors.Is(err, c.ErrStaleGeneration) {
				t.Fatal(err)
			}
		})
	}
}

func TestTransientWrongGenerationRemainsUntrusted(t *testing.T) {
	f := &fake{}
	o := ownerFor(f)
	if err := o.Connect(t.Context(), "", "fixture"); err != nil {
		t.Fatal(err)
	}
	f.out.Generation = 2
	s := o.Snapshot()
	if s.Active || !s.CleanupUnconfirmed {
		t.Fatal(s)
	}
	f.out.Generation = 1
	if err := o.Observe(t.Context(), func(context.Context, c.Generation, c.ObservationSource) error {
		t.Fatal("observation trusted after generation mismatch")
		return nil
	}); !errors.Is(err, c.ErrStaleGeneration) {
		t.Fatal(err)
	}
	if err := o.Disconnect(); !errors.Is(err, c.ErrStaleGeneration) {
		t.Fatal(err)
	}
}
