// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
// Package sessiondiagnostics composes existing read-only Core observations for
// foreground applications. It has no network, peer or lifecycle authority.
package sessiondiagnostics

import (
	"context"
	"io"
	"sync"
	"time"

	"chimera.dev/chimeraapp/internal/sessionlifecycle"
	c "chimera.dev/contracts"
	h "chimera.dev/controller/telemetry/connectionhealth"
	"chimera.dev/controller/telemetry/sessiondiag"
)

// Source exposes only the application manager's observation callback.
type Source interface {
	Observe(context.Context, func(context.Context, c.Generation, c.ObservationSource) error) error
}

// Observation owns one canonical collector for the lifetime of a foreground
// command. It reports only typed advisory states, never raw backend errors.
// Sample and Final are called serially by the command's existing owner.
type Observation struct {
	source    Source
	collector *sessiondiag.Collector
	report    func(string)
	mu        sync.Mutex
	last      string
}

func New(source Source, report func(string)) (*Observation, error) {
	if sessionlifecycle.MissingOwner(source) {
		return nil, sessiondiag.ErrEvidence
	}
	collector, err := sessiondiag.NewCollector(h.Config{Freshness: 15 * time.Second, RequiredSuccesses: 2}, 512)
	if err != nil {
		return nil, err
	}
	return &Observation{source: source, collector: collector, report: report}, nil
}

func (o *Observation) sample(ctx context.Context, report bool) {
	if sessionlifecycle.MissingOwner(ctx) || ctx.Err() != nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	state := "unavailable"
	if o.source.Observe(ctx, o.collector.Observe) == nil && ctx.Err() == nil {
		if snapshot, err := o.collector.Snapshot(); err == nil {
			state = string(snapshot.State)
		}
	}
	if report && state != o.last {
		o.last = state
		if o.report != nil {
			o.report(state)
		}
	}
}

func (o *Observation) Sample(ctx context.Context) { o.sample(ctx, true) }

// Final is called only after the existing owner joins its observation worker
// and retires the backend. A final observation is evidence, not cleanup proof.
func (o *Observation) Final(report bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	o.sample(ctx, report)
}

func (o *Observation) WriteBundle(w io.Writer) error { return o.collector.WriteBundle(w) }
