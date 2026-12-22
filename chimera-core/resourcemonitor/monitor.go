// SPDX-License-Identifier: Apache-2.0

// Package resourcemonitor evaluates resource gauges; it never enforces policy.
package resourcemonitor

import (
	"errors"
	"sync"
	"time"
)

type Metric uint8

const (
	HeapBytes Metric = iota
	Goroutines
	OpenHandles
	MetricCount
)

type Gauge struct {
	Value   uint64
	Present bool
}
type Sample struct {
	Epoch uint64
	// Elapsed is monotonic time since the caller's epoch began, not wall time.
	Elapsed time.Duration
	Gauges  [MetricCount]Gauge
}

type Rule struct {
	// Growth is the absolute increase over the first available sample in an epoch.
	// Zero disables this check. Ceiling zero disables the hard ceiling check.
	Growth, Ceiling uint64
}
type Policy struct {
	Rules                [MetricCount]Rule
	Consecutive          uint32
	SustainedFor, MaxGap time.Duration
	History              int
}

type Status string

const (
	Unknown         Status = "unknown"
	Unmonitored     Status = "unmonitored"
	Normal          Status = "normal"
	Watching        Status = "watching"
	SustainedGrowth Status = "sustained_growth"
	CeilingExceeded Status = "ceiling_exceeded"
)

type Reading struct {
	Status      Status
	Value       Gauge
	Baseline    Gauge
	Consecutive uint32
	Since       time.Duration
}
type Report struct {
	Epoch       uint64
	HasSample   bool
	LastElapsed time.Duration
	Stale       bool
	Metrics     [MetricCount]Reading
}

var (
	ErrPolicy = errors.New("invalid resource monitor policy")
	ErrEpoch  = errors.New("invalid or stale resource epoch")
	ErrTime   = errors.New("non-monotonic resource time")
	ErrGauge  = errors.New("invalid resource gauge")
)

type Monitor struct {
	mu         sync.Mutex
	p          Policy
	report     Report
	ring       []Sample
	next, used int
}

func New(p Policy) (*Monitor, error) {
	if p.History < 1 || p.History > 4096 || p.Consecutive < 2 || p.SustainedFor <= 0 || p.MaxGap <= 0 {
		return nil, ErrPolicy
	}
	enabled := false
	for _, r := range p.Rules {
		if r.Growth != 0 || r.Ceiling != 0 {
			enabled = true
		}
	}
	if !enabled {
		return nil, ErrPolicy
	}
	m := &Monitor{p: p, ring: make([]Sample, p.History)}
	m.clear(0)
	return m, nil
}
func (m *Monitor) clear(epoch uint64) {
	m.report = Report{Epoch: epoch}
	for i := range m.report.Metrics {
		m.report.Metrics[i].Status = Unknown
	}
	m.next, m.used = 0, 0
	clear(m.ring)
}

// StartEpoch explicitly resets baselines and history. Never call this merely to
// clear an alarm; the caller must identify a real new process/measurement epoch.
func (m *Monitor) StartEpoch(epoch uint64) error {
	if m == nil {
		return ErrPolicy
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.ring) == 0 {
		return ErrPolicy
	}
	if epoch == 0 || epoch <= m.report.Epoch {
		return ErrEpoch
	}
	m.clear(epoch)
	return nil
}

// Record atomically validates and consumes one observation. Missing metrics
// break the sustained-growth streak; the original baseline is retained.
func (m *Monitor) Record(s Sample) error {
	if m == nil {
		return ErrPolicy
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.ring) == 0 {
		return ErrPolicy
	}
	if s.Epoch == 0 || s.Epoch != m.report.Epoch {
		return ErrEpoch
	}
	if s.Elapsed < 0 || (m.report.HasSample && s.Elapsed <= m.report.LastElapsed) {
		return ErrTime
	}
	for _, g := range s.Gauges {
		if !g.Present && g.Value != 0 {
			return ErrGauge
		}
	}
	gap := m.report.HasSample && s.Elapsed-m.report.LastElapsed > m.p.MaxGap
	for i, g := range s.Gauges {
		r := &m.report.Metrics[i]
		rule := m.p.Rules[i]
		r.Value = g
		if gap || !g.Present {
			r.Consecutive = 0
			r.Since = 0
		}
		if !g.Present {
			r.Status = Unknown
			continue
		}
		if !r.Baseline.Present {
			r.Baseline = g
		}
		if rule.Growth == 0 && rule.Ceiling == 0 {
			r.Status = Unmonitored
			continue
		}
		r.Status = Normal
		if rule.Growth > 0 && g.Value >= r.Baseline.Value && g.Value-r.Baseline.Value >= rule.Growth {
			if r.Consecutive == 0 {
				r.Since = s.Elapsed
			}
			if r.Consecutive < ^uint32(0) {
				r.Consecutive++
			}
			r.Status = Watching
			if r.Consecutive >= m.p.Consecutive && s.Elapsed-r.Since >= m.p.SustainedFor {
				r.Status = SustainedGrowth
			}
		} else {
			r.Consecutive = 0
			r.Since = 0
		}
		if rule.Ceiling > 0 && g.Value >= rule.Ceiling {
			r.Status = CeilingExceeded
		}
	}
	m.report.HasSample = true
	m.report.LastElapsed = s.Elapsed
	m.ring[m.next] = s
	m.next = (m.next + 1) % len(m.ring)
	if m.used < len(m.ring) {
		m.used++
	}
	return nil
}

// Snapshot reports unknown, not healthy, when no recent observation exists.
// This does not erase historical evidence, nor infer that a resource recovered.
func (m *Monitor) Snapshot(epoch uint64, now time.Duration) (Report, error) {
	if m == nil {
		return Report{}, ErrPolicy
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.ring) == 0 {
		return Report{}, ErrPolicy
	}
	if epoch == 0 || epoch != m.report.Epoch {
		return Report{}, ErrEpoch
	}
	if now < 0 || (m.report.HasSample && now < m.report.LastElapsed) {
		return Report{}, ErrTime
	}
	out := m.report
	if !out.HasSample || now-out.LastElapsed > m.p.MaxGap {
		out.Stale = true
		for i := range out.Metrics {
			out.Metrics[i].Status = Unknown
			out.Metrics[i].Value = Gauge{}
			out.Metrics[i].Consecutive = 0
			out.Metrics[i].Since = 0
		}
	}
	return out, nil
}
