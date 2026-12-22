// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package processresources

import (
	"sync"
	"time"

	"chimera.dev/resourcemonitor"
)

// Observer is local process diagnostics only. One process epoch lasts for
// the life of this host; disconnecting does not reset the measurements.
type Observer struct {
	mu      sync.Mutex
	start   time.Time
	monitor *resourcemonitor.Monitor
}

// Diagnostic growth thresholds are conservative provisional defaults, not
// resource limits, security decisions, or qualified leak-detection criteria.
func NewObserver() (*Observer, error) {
	p := resourcemonitor.Policy{
		Consecutive: 3, SustainedFor: 30 * time.Second,
		MaxGap: 10 * time.Second, History: 64,
	}
	p.Rules[resourcemonitor.HeapBytes] = resourcemonitor.Rule{Growth: 128 << 20}
	p.Rules[resourcemonitor.Goroutines] = resourcemonitor.Rule{Growth: 64}
	p.Rules[resourcemonitor.OpenHandles] = resourcemonitor.Rule{Growth: 128}
	m, err := resourcemonitor.New(p)
	if err != nil {
		return nil, err
	}
	if err := m.StartEpoch(1); err != nil {
		return nil, err
	}
	return &Observer{start: time.Now(), monitor: m}, nil
}

func (o *Observer) Observe() {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.monitor == nil || o.start.IsZero() {
		return
	}
	// A rejected sample is not a fresh observation. The existing monitor
	// retains its last observation and marks it stale when the gap expires.
	_ = o.monitor.Record(Read(1, time.Since(o.start)))
}

type Reading struct {
	Status resourcemonitor.Status `json:"status"`
	Value  *uint64                `json:"value,omitempty"`
}

type Report struct {
	Stale       bool    `json:"stale"`
	HeapBytes   Reading `json:"heap_bytes"`
	Goroutines  Reading `json:"goroutines"`
	OpenHandles Reading `json:"open_handles"`
}

func (o *Observer) Snapshot() *Report {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.monitor == nil || o.start.IsZero() {
		return nil
	}
	r, err := o.monitor.Snapshot(1, time.Since(o.start))
	if err != nil {
		return nil
	}
	return project(r)
}

func project(r resourcemonitor.Report) *Report {
	reading := func(v resourcemonitor.Reading) Reading {
		if r.Stale || !v.Value.Present {
			return Reading{Status: resourcemonitor.Unknown}
		}
		return Reading{Status: v.Status, Value: &v.Value.Value}
	}
	return &Report{
		Stale: r.Stale, HeapBytes: reading(r.Metrics[resourcemonitor.HeapBytes]),
		Goroutines:  reading(r.Metrics[resourcemonitor.Goroutines]),
		OpenHandles: reading(r.Metrics[resourcemonitor.OpenHandles]),
	}
}

// HistorySample is a historical local process measurement, not current health.
// Missing gauges remain absent rather than being represented as zero.
type HistorySample struct {
	ElapsedMillis int64   `json:"elapsed_millis"`
	HeapBytes     *uint64 `json:"heap_bytes,omitempty"`
	Goroutines    *uint64 `json:"goroutines,omitempty"`
	OpenHandles   *uint64 `json:"open_handles,omitempty"`
}
