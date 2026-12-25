// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
// Package lifecycle coordinates a single authorised application session using
// backend contracts. Native acquisition and configuration stay with the adapter.
package lifecycle

import (
	"context"
	"errors"
	"sync"
	"time"

	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
)

// Outcome is trusted local owner readback, not proof of remote connectivity.
// CleanupError is sticky; Detail is a private operation error for the host.
type Outcome struct {
	Generation   c.Generation
	Active       bool
	CleanupError error
	Detail       error
}

// Attempt is one backend admission and observation lifetime. Only the host's
// authorised composition creates attempts. No protected capability is granted.
type Attempt interface {
	c.Backend
	c.ObservationSource
	PeerHandshakes(context.Context, c.Generation) ([]time.Time, error)
	Outcome() Outcome
	ForgetInput()
	ClearDetail()
}

type Factory func(profile, iface string) (Attempt, c.Capability)
type ReleaseFactory func() Attempt

// Owner serializes admission, observation and release. Never reenter from a
// factory, attempt or collector. An unsuccessful cleanup blocks replacement.
type Owner struct {
	mu                sync.Mutex
	factory           Factory
	release           ReleaseFactory
	generation        c.Generation
	currentGeneration c.Generation // zero only for a pre-admission release
	current, last     Attempt
	sticky            error
}

func New(factory Factory, release ReleaseFactory) *Owner {
	return &Owner{factory: factory, release: release}
}

// Snapshot contains only ownership metadata and no backend operation handle.
type Snapshot struct {
	Generation                                             c.Generation
	HasCurrent, HasObservation, Active, CleanupUnconfirmed bool
}

func (o *Owner) Snapshot() Snapshot {
	o.mu.Lock()
	defer o.mu.Unlock()
	s := Snapshot{Generation: o.generation, HasCurrent: o.current != nil, HasObservation: o.last != nil}
	if o.current != nil {
		out := o.inspectCurrent()
		s.Active = out.Active && out.Generation == o.currentGeneration
		s.CleanupUnconfirmed = o.sticky != nil
	}
	return s
}

func detail(out Outcome, err error) error {
	if err != nil && out.Detail != nil {
		return out.Detail
	}
	return err
}

// inspectCurrent is called under mu. Any observed ownership uncertainty is
// permanent for this owner; a later apparently clean response cannot erase it.
func (o *Owner) inspectCurrent() Outcome {
	out := o.current.Outcome()
	if o.sticky == nil {
		var generationErr error
		if out.Generation != o.currentGeneration {
			generationErr = c.ErrStaleGeneration
		}
		if out.CleanupError != nil || generationErr != nil {
			o.sticky = errors.Join(generationErr, detail(out, out.CleanupError))
		}
	}
	return out
}

func (o *Owner) Connect(ctx context.Context, profile, iface string) error {
	if ctx == nil {
		return errors.New("application context required")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if o.current != nil {
		out := o.inspectCurrent()
		if o.sticky != nil {
			return o.sticky
		}
		if out.Active {
			return errors.New("Chimera is already connected")
		}
	}
	if o.generation == ^c.Generation(0) {
		return c.ErrInvalidGeneration
	}
	if o.factory == nil {
		return c.ErrUnsupported
	}
	b, required := o.factory(profile, iface)
	if b == nil {
		return c.ErrUnsupported
	}
	next := o.generation + 1
	err := b.Start(ctx, next, required)
	b.ForgetInput()
	out := b.Outcome()
	if out.Generation == 0 && !out.Active && out.CleanupError == nil && err != nil {
		return err
	}
	// A contradictory owner response is not a successful admission. Retain the
	// attempted owner and require explicit release instead of replacing it.
	if out.Generation != next || (err == nil && (!out.Active || out.CleanupError != nil)) || (err != nil && out.Active) {
		o.generation = next
		o.current = b
		o.currentGeneration = next
		o.sticky = errors.Join(c.ErrBackendFailure, err, out.CleanupError, errInconsistent)
		// This attempt cannot supply trustworthy generation-bound observations.
		o.last = nil
		return o.sticky
	}
	o.generation = next
	o.current = b
	o.currentGeneration = next
	o.last = b
	result := detail(out, err)
	if out.CleanupError == nil {
		b.ClearDetail()
	} else {
		o.sticky = detail(out, out.CleanupError)
	}
	return result
}

var errInconsistent = errors.New("inconsistent backend admission readback")

func (o *Owner) Disconnect() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.current == nil {
		if o.release == nil {
			return c.ErrUnsupported
		}
		o.current = o.release()
		if o.current == nil {
			return c.ErrUnsupported
		}
	}
	// Read before Close as well: a faulty cleanup implementation may erase an
	// earlier error or change its generation while reporting success.
	o.inspectCurrent()
	err := o.current.Close(context.Background())
	out := o.inspectCurrent()
	result := detail(out, err)
	if err == nil && (out.Active || out.CleanupError != nil) {
		result = errors.Join(c.ErrBackendFailure, out.CleanupError)
	}
	// Core retains cleanup uncertainty independently of backend readback.
	// Even if a faulty adapter later drops its sticky error, replacement
	// remains prohibited until a fresh owner is explicitly constructed.
	if o.sticky == nil && result != nil {
		o.sticky = result
	}
	if o.sticky != nil && !errors.Is(result, o.sticky) {
		if result == nil {
			result = o.sticky
		} else {
			result = errors.Join(o.sticky, result)
		}
	}
	if result != nil && out.Generation == 0 {
		o.last = nil
	}
	if result == nil {
		o.current = nil
		o.currentGeneration = 0
	}
	return result
}

func (o *Owner) Observe(ctx context.Context, collect func(context.Context, c.Generation, c.ObservationSource) error) error {
	if ctx == nil {
		return errors.New("application context required")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if collect == nil || o.last == nil {
		return c.ErrInactive
	}
	if o.current != nil {
		o.inspectCurrent()
	}
	if errors.Is(o.sticky, c.ErrStaleGeneration) || o.last.Outcome().Generation != o.generation {
		return c.ErrStaleGeneration
	}
	err := collect(ctx, o.generation, observationView{o.last})
	if o.current != nil {
		o.inspectCurrent()
	}
	if errors.Is(o.sticky, c.ErrStaleGeneration) || o.last.Outcome().Generation != o.generation {
		return errors.Join(err, c.ErrStaleGeneration)
	}
	return err
}

// Never expose the underlying Backend, even through interface assertion.
type observationView struct{ b Attempt }

func (v observationView) Capabilities() c.Capabilities { return v.b.Capabilities() }
func (v observationView) Events(ctx context.Context, g c.Generation, after uint64) ([]c.Event, error) {
	return v.b.Events(ctx, g, after)
}
func (v observationView) Health(ctx context.Context, g c.Generation) (c.Health, error) {
	return v.b.Health(ctx, g)
}
func (v observationView) PeerHandshakes(ctx context.Context, g c.Generation) ([]time.Time, error) {
	return v.b.PeerHandshakes(ctx, g)
}
