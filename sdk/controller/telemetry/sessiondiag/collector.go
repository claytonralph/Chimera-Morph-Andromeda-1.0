// SPDX-License-Identifier: Apache-2.0

package sessiondiag

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	h "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/telemetry/connectionhealth"
	d "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/telemetry/diagnostics"
)

// ObservationSource has no actuation operations. The lifecycle owner binds it
// to the current admitted generation. Implementations must not call back into
// the collector during observation. Polling is advisory and does not prove
// that an unreported transition did not occur between observations.
type ObservationSource = c.ObservationSource

const maxPollAttempts = 3
const maxPollEvents = 4096

// Poll consumes canonical events, obtains a health sample, and checks for
// events emitted during that sample. Unavailable, malformed, or continuously
// changing evidence invalidates the diagnostic generation; it never retains an
// operational result from before the gap. A newer authorised Begin can recover.
// This is an observation operation only; cancellation cannot stop the VPN.
func (m *Monitor) Poll(ctx context.Context, g c.Generation, src ObservationSource) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.check(uint64(g), time.Now()); err != nil {
		return err
	}
	fail := func(err error) error {
		// Export a typed, redacted reason, never an arbitrary backend error.
		at := time.Now()
		if !m.stopped && m.checkTime(at) == nil {
			_ = m.record(at, d.Backend, d.BackendDegraded, d.Unavailable)
			m.at = at
		}
		m.fault = true
		return err
	}
	if src == nil || !src.Capabilities().Has(c.CapabilityEvents) {
		return fail(c.ErrUnsupported)
	}
	read := func() ([]c.Event, error) {
		events, err := src.Events(ctx, g, m.cursor)
		if err != nil {
			if errors.Is(err, c.ErrEventGap) {
				return nil, c.ErrEventGap
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, ErrEvidence
		}
		if len(events) > maxPollEvents {
			return nil, c.ErrEventGap
		}
		return events, nil
	}
	apply := func(events []c.Event) error {
		for _, event := range events {
			if event.Generation != g {
				return h.ErrScope
			}
			if err := m.eventLocked(event, time.Now()); err != nil {
				return err
			}
		}
		return nil
	}
	for attempt := 0; attempt < maxPollAttempts; attempt++ {
		events, err := read()
		if err != nil {
			return fail(err)
		}
		if err = apply(events); err != nil {
			return fail(err)
		}
		if m.cursor == 0 {
			return fail(c.ErrEventGap)
		}
		v, err := src.Health(ctx, g)
		if err != nil {
			return fail(ErrEvidence)
		}
		if v.Generation != g {
			return fail(h.ErrScope)
		}
		events, err = read()
		if err != nil {
			return fail(err)
		}
		if err = ctx.Err(); err != nil {
			return fail(err)
		}
		if len(events) > 0 {
			if err = apply(events); err != nil {
				return fail(err)
			}
			continue // sample predated a lifecycle transition; discard it
		}
		if err = m.healthLocked(v, time.Now()); err != nil {
			return fail(err)
		}
		return nil
	}
	return fail(ErrEvidence)
}

// Collector is a lifecycle-owner composition for read-only telemetry. It
// retains only the current generation, including after stop, until a newer
// admitted generation replaces it. It exposes no probe-authorisation API.
type Collector struct {
	mu         sync.Mutex
	monitor    *Monitor
	generation c.Generation
	// Handshake evidence bookkeeping for the current generation.
	epoch     h.Scope   // health scope last seen by the collector
	epochSeen time.Time // when that scope was first seen
	authEpoch h.Scope   // scope already authenticated from a handshake
}

// PeerHandshakeSource is optional, read-only evidence supplied by the
// lifecycle owner's backend adapter: the completion time of each peer's most
// recent cryptographic handshake, read per peer from the device of the bound
// generation. A completed handshake proves the peer holds its key, so it may
// mark the session authenticated. It is not a data-path probe and can never
// make the session operational.
type PeerHandshakeSource interface {
	PeerHandshakes(context.Context, c.Generation) ([]time.Time, error)
}

func NewCollector(cfg h.Config, capacity int) (*Collector, error) {
	m, err := New(cfg, capacity)
	if err != nil {
		return nil, err
	}
	return &Collector{monitor: m}, nil
}

// Observe must be called only by the authorised lifecycle owner after backend
// admission (including failure). Old generations cannot replace newer state.
func (o *Collector) Observe(ctx context.Context, g c.Generation, src ObservationSource) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if g == 0 || g < o.generation {
		return h.ErrScope
	}
	if g > o.generation {
		if _, err := o.monitor.Begin(g, time.Now()); err != nil {
			return err
		}
		o.generation = g
		o.epoch, o.epochSeen, o.authEpoch = h.Scope{}, time.Time{}, h.Scope{}
	}
	if err := o.monitor.Poll(ctx, g, src); err != nil {
		return err
	}
	if hs, ok := src.(PeerHandshakeSource); ok {
		o.observeHandshakesLocked(ctx, g, hs)
	}
	return nil
}

// observeHandshakesLocked marks the current health epoch authenticated at
// most once, from a handshake that completed within it. The first epoch of a
// generation accepts any handshake on that generation's device. A later
// epoch, opened by degradation or recovery, requires a handshake completed
// after the collector first saw that epoch. Evidence errors are ignored: they
// withhold authentication but do not invalidate the polled health.
func (o *Collector) observeHandshakesLocked(ctx context.Context, g c.Generation, src PeerHandshakeSource) {
	scope, ok := o.monitor.currentScope(g)
	if !ok {
		return
	}
	now := time.Now()
	if scope != o.epoch {
		o.epoch, o.epochSeen = scope, now
	}
	if o.authEpoch == scope {
		return
	}
	times, err := src.PeerHandshakes(ctx, g)
	if err != nil || ctx.Err() != nil {
		return
	}
	var latest time.Time
	for _, t := range times {
		if t.After(latest) && !t.After(now) {
			latest = t
		}
	}
	if latest.IsZero() || (scope.Epoch > 1 && !latest.After(o.epochSeen)) {
		return
	}
	if o.monitor.Authenticate(scope, now) == nil {
		o.authEpoch = scope
	}
}
func (o *Collector) Snapshot() (h.Snapshot, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.generation == 0 {
		return h.Snapshot{}, ErrEvidence
	}
	return o.monitor.Read(time.Now())
}
func (o *Collector) WriteBundle(w io.Writer) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.generation == 0 {
		return ErrEvidence
	}
	return o.monitor.WriteBundle(w)
}
