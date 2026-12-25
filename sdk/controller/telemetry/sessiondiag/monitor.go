// SPDX-License-Identifier: Apache-2.0

// Package sessiondiag bridges the permanent neutral contracts into the bounded
// journal and evidence-epoch health engine. No actuation, raw logs or secrets.
package sessiondiag

import (
	"errors"
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	h "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/telemetry/connectionhealth"
	d "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/telemetry/diagnostics"
	"io"
	"sync"
	"time"
)

var ErrEvidence = errors.New("diagnostic evidence invalid or incomplete")

// Monitor is owned by a single authorised lifecycle composition. It does not
// admit a backend, prove the path of a probe, or make security decisions.
// A gap in current-generation events invalidates the displayed health until an
// explicitly authorised newer generation. Rejected stale callbacks do not.
type Monitor struct {
	mu                     sync.Mutex
	journal                *d.Journal
	health                 *h.Tracker
	scope                  h.Scope
	cursor                 uint64
	state                  c.State
	at                     time.Time
	stopped, failed, fault bool
}

func New(cfg h.Config, capacity int) (*Monitor, error) {
	t, e := h.New(cfg)
	if e != nil {
		return nil, e
	}
	j, e := d.New(capacity)
	if e != nil {
		return nil, e
	}
	return &Monitor{journal: j, health: t}, nil
}
func (m *Monitor) checkTime(at time.Time) error {
	if at.IsZero() || at.UTC().Year() < 1 || at.UTC().Year() > 9999 || (!m.at.IsZero() && at.Before(m.at)) {
		return h.ErrTime
	}
	return nil
}
func (m *Monitor) check(g uint64, at time.Time) error {
	if g == 0 || g != m.scope.Generation {
		return h.ErrScope
	}
	if m.fault {
		return ErrEvidence
	}
	return m.checkTime(at)
}
func (m *Monitor) Begin(g c.Generation, at time.Time) (h.Scope, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.checkTime(at); e != nil {
		return h.Scope{}, e
	}
	s, e := m.health.Begin(uint64(g), at)
	if e != nil {
		return h.Scope{}, e
	}
	if e = m.journal.Begin(uint64(g), at); e != nil {
		m.fault = true
		return h.Scope{}, e
	}
	m.scope = s
	m.cursor = 0
	m.state = c.StateInitialised
	m.at = at
	m.stopped = false
	m.failed = false
	m.fault = false
	return s, nil
}
func (m *Monitor) record(at time.Time, comp d.Component, kind d.Kind, reason d.Reason) error {
	return m.journal.Record(d.Observation{Generation: m.scope.Generation, At: at, Component: comp, Kind: kind, Reason: reason})
}
func (m *Monitor) signal(at time.Time, signal h.Signal, comp d.Component, kind d.Kind, reason d.Reason) error {
	s, e := m.health.Observe(m.scope, signal, at)
	if e != nil {
		return e
	}
	m.scope = s
	if e = m.record(at, comp, kind, reason); e != nil {
		m.fault = true
		return e
	}
	return nil
}
func (m *Monitor) stateChange(next c.State, at time.Time) error {
	if next > c.StateFailed {
		return ErrEvidence
	}
	if m.stopped {
		if next == c.StateDisconnected {
			return nil
		}
		return h.ErrTransition
	}
	if next == m.state {
		return nil
	}
	if m.failed && next != c.StateDisconnected {
		return h.ErrTransition
	}
	var e error
	switch next {
	case c.StateDisconnected:
		s, err := m.health.Observe(m.scope, h.Stopped, at)
		if err != nil {
			return err
		}
		m.scope = s
		e = m.journal.End(m.scope.Generation, at)
		if e == nil {
			m.stopped = true
		}
	case c.StateFailed:
		e = m.signal(at, h.BackendFailed, d.Backend, d.BackendFailed, d.Unknown)
		if e == nil {
			m.failed = true
		}
	case c.StateRecovering:
		e = m.signal(at, h.RecoveryStarted, d.Recovery, d.RecoveryStarted, "")
	case c.StateReboundUnverified:
		sig := h.BackendDegraded
		if m.state == c.StateRecovering {
			sig = h.RebindSucceeded
		}
		e = m.signal(at, sig, d.Recovery, d.RebindSucceeded, "")
	case c.StateDegraded, c.StateInitialised:
		e = m.signal(at, h.BackendDegraded, d.Backend, d.BackendDegraded, d.Unknown)
	case c.StateAuthenticated, c.StateVerifiedDataplane:
		// Backend aggregate health is not a peer-bound probe ticket. Do not grant
		// authentication or operational status from an enum, counter or timestamp.
		if m.state == c.StateRecovering {
			e = m.signal(at, h.BackendDegraded, d.Backend, d.BackendDegraded, d.Unknown)
		}
		if e == nil {
			e = m.record(at, d.Backend, d.AuthenticationReported, "")
		}
	}
	if e != nil {
		m.fault = true
		return e
	}
	m.state = next
	return nil
}

// Event consumes one strictly ordered canonical backend event. Started means
// the backend admitted the generation already begun by the owner. It does not
// imply authenticated connectivity. Missing events fail closed for diagnostics.
func (m *Monitor) Event(v c.Event, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.eventLocked(v, at)
}

func (m *Monitor) eventLocked(v c.Event, at time.Time) error {
	if e := m.check(uint64(v.Generation), at); e != nil {
		return e
	}
	if v.Sequence == 0 || m.cursor == ^uint64(0) || v.Sequence != m.cursor+1 {
		m.fault = true
		return c.ErrEventGap
	}
	var e error
	switch v.Kind {
	case c.EventStarted:
		if m.cursor != 0 || v.State != c.StateInitialised || m.stopped || m.failed {
			e = ErrEvidence
		}
	case c.EventStopped:
		if m.cursor == 0 || v.State != c.StateDisconnected {
			e = ErrEvidence
		} else {
			e = m.stateChange(v.State, at)
		}
	case c.EventFailed:
		if v.State != c.StateFailed {
			e = ErrEvidence
		} else {
			e = m.stateChange(v.State, at)
		}
	case c.EventHealthChanged:
		if m.cursor == 0 {
			e = ErrEvidence
		} else {
			e = m.stateChange(v.State, at)
		}
	default:
		e = ErrEvidence
	}
	if e != nil {
		m.fault = true
		return e
	}
	m.cursor = v.Sequence
	m.at = at
	return nil
}

// Health records backend-local state and counters. It never uses the reported
// AuthenticatedAt or StateVerifiedDataplane to issue an authenticated probe.
func (m *Monitor) Health(v c.Health, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.healthLocked(v, at)
}

func (m *Monitor) healthLocked(v c.Health, at time.Time) error {
	if e := m.check(uint64(v.Generation), at); e != nil {
		return e
	}
	if e := m.stateChange(v.State, at); e != nil {
		m.fault = true
		return e
	}
	if v.CountersAvailable && !m.stopped {
		if e := m.journal.Record(d.Observation{Generation: m.scope.Generation, At: at, Component: d.Backend, Kind: d.CountersObserved, RxBytes: v.LocalRXBytes, TxBytes: v.LocalTXBytes}); e != nil {
			m.fault = true
			return e
		}
	}
	m.at = at
	return nil
}

// currentScope reports the live health scope of generation g, if the
// monitor is still collecting evidence for it.
func (m *Monitor) currentScope(g c.Generation) (h.Scope, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if uint64(g) != m.scope.Generation || m.fault || m.stopped || m.failed {
		return h.Scope{}, false
	}
	return m.scope, true
}

// Authenticate is only for the trusted, peer-bound evidence producer. Scope
// must have been captured before the exchange, never reassigned on completion.
func (m *Monitor) Authenticate(s h.Scope, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.check(s.Generation, at); e != nil {
		return e
	}
	if s != m.scope {
		return h.ErrScope
	}
	if e := m.signal(at, h.HandshakeObserved, d.Backend, d.HandshakeObserved, ""); e != nil {
		return e
	}
	m.at = at
	return nil
}
func (m *Monitor) IssueProbe(s h.Scope, at time.Time) (h.Ticket, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.check(s.Generation, at); e != nil {
		return h.Ticket{}, e
	}
	ticket, e := m.health.IssueProbe(s, at)
	if e == nil {
		m.at = at
	}
	return ticket, e
}

// CompleteProbe accepts success only from the actual authenticated, peer-bound
// path verifier. The monitor cannot prove that the caller met that obligation.
func (m *Monitor) CompleteProbe(ticket h.Ticket, outcome h.Outcome, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fault {
		return ErrEvidence
	}
	if e := m.checkTime(at); e != nil {
		return e
	}
	actual, e := m.health.CompleteProbeOutcome(ticket, outcome, at)
	if e != nil {
		return e
	}
	kind, reason := d.ProbeUnknown, d.Unknown
	if actual == h.Success {
		kind, reason = d.ProbeSucceeded, ""
	} else if actual == h.Failure {
		kind, reason = d.ProbeFailed, d.Unknown
	}
	if e = m.record(at, d.Probe, kind, reason); e != nil {
		m.fault = true
		return e
	}
	m.at = at
	return nil
}
func (m *Monitor) Read(at time.Time) (h.Snapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fault {
		return h.Snapshot{}, ErrEvidence
	}
	if e := m.checkTime(at); e != nil {
		return h.Snapshot{}, e
	}
	s, e := m.health.Read(at)
	if e == nil {
		m.at = at
	}
	return s, e
}
func (m *Monitor) WriteBundle(w io.Writer) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.journal.WriteBundle(w)
}
