// SPDX-License-Identifier: Apache-2.0

// Package connectionhealth evaluates sampled dataplane health. It is advisory:
// it cannot authorise routing, firewall changes, recovery, or security claims.
package connectionhealth

import (
	"errors"
	"math"
	"sync"
	"time"
)

type State string

const (
	Disconnected  State = "disconnected"
	Initialising  State = "initialising"
	Authenticated State = "authenticated"
	Operational   State = "dataplane_operational"
	Degraded      State = "degraded"
	Recovering    State = "recovering"
	Failed        State = "failed"
)

type Signal uint8

const (
	HandshakeObserved Signal = iota + 1
	ReceiveWorkerStopped
	NetworkChanged
	RecoveryStarted
	RebindSucceeded
	RecoveryFailed
	RecoveryExhausted
	SecurityBlocked
	Stopped
	BackendDegraded
	BackendFailed
)

type Outcome uint8

const (
	// Success means a fresh, authenticated, peer-bound round trip on the intended
	// tunnel, not a handshake, socket open, byte count or public internet ping.
	Success Outcome = iota + 1
	Failure
	Unknown
)

var (
	ErrConfig     = errors.New("invalid connection health configuration")
	ErrScope      = errors.New("stale or invalid connection health scope")
	ErrTime       = errors.New("invalid or backwards observation time")
	ErrTransition = errors.New("invalid connection health transition")
	ErrProbe      = errors.New("stale or invalid probe ticket")
	ErrExhausted  = errors.New("connection health ordinal exhausted")
)

type Config struct {
	Freshness         time.Duration
	RequiredSuccesses uint8
}

// Scope identifies an activation and its current evidence epoch. Capture it
// before starting asynchronous work, never relabel a delayed result.
type Scope struct{ Generation, Epoch uint64 }

// Ticket is an opaque identifier for one probe issued by this tracker.
type Ticket struct {
	owner   *Tracker
	scope   Scope
	ordinal uint64
}

type Snapshot struct {
	Scope                Scope
	State                State
	AuthenticatedInEpoch bool
	ConsecutiveSuccesses uint8
	LastSuccess          time.Time
	EvidenceFresh        bool
	ProbePending         bool
}

// Tracker has fixed-size state and is safe for concurrent calls. All timestamps
// are local monotonic admission times, not remote timestamps. A read advances the
// time watermark too, preventing older reads from resurrecting expired evidence.
// A tracker must be constructed with New and must not be copied after use.
type Tracker struct {
	mu                        sync.Mutex
	cfg                       Config
	scope                     Scope
	phase                     State
	at, lastSuccess, probeAt  time.Time
	authenticated, hasFailure bool
	streak                    uint8
	ordinal, pending          uint64
}

func New(cfg Config) (*Tracker, error) {
	if cfg.Freshness <= 0 || cfg.Freshness > 24*time.Hour || cfg.RequiredSuccesses == 0 || cfg.RequiredSuccesses > 16 {
		return nil, ErrConfig
	}
	return &Tracker{cfg: cfg, phase: Disconnected}, nil
}

func (t *Tracker) checkTime(at time.Time) error {
	if at.IsZero() || (!t.at.IsZero() && at.Before(t.at)) {
		return ErrTime
	}
	return nil
}
func (t *Tracker) checkScope(s Scope) error {
	if s.Generation == 0 || s != t.scope {
		return ErrScope
	}
	return nil
}
func (t *Tracker) clearEvidence() {
	t.authenticated = false
	t.hasFailure = false
	t.streak = 0
	t.lastSuccess = time.Time{}
	t.pending = 0
	t.probeAt = time.Time{}
}
func (t *Tracker) terminal() bool { return t.phase == Disconnected || t.phase == Failed }

// Begin establishes a strictly newer activation and invalidates all prior work.
func (t *Tracker) Begin(generation uint64, at time.Time) (Scope, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cfg.Freshness <= 0 {
		return Scope{}, ErrConfig
	}
	if generation == 0 || generation <= t.scope.Generation {
		return Scope{}, ErrScope
	}
	if err := t.checkTime(at); err != nil {
		return Scope{}, err
	}
	t.scope = Scope{generation, 1}
	t.clearEvidence()
	t.ordinal = 0
	t.phase = Initialising
	t.at = at
	return t.scope, nil
}

// Observe accepts lifecycle signals, not health assertions from the caller.
// Invalidating signals advance the epoch. The producer must use the returned
// scope for subsequent work. Rebind success never restores operational health.
func (t *Tracker) Observe(scope Scope, signal Signal, at time.Time) (Scope, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.checkScope(scope); err != nil {
		return Scope{}, err
	}
	if err := t.checkTime(at); err != nil {
		return Scope{}, err
	}
	if t.terminal() && !(t.phase == Failed && signal == Stopped) {
		return Scope{}, ErrTransition
	}
	switch signal {
	case HandshakeObserved:
		if t.phase == Recovering {
			return Scope{}, ErrTransition
		}
		t.authenticated = true
		t.at = at
		return t.scope, nil
	case ReceiveWorkerStopped, NetworkChanged, SecurityBlocked, Stopped, BackendDegraded, BackendFailed:
	case RecoveryStarted:
		if t.phase == Recovering {
			return Scope{}, ErrTransition
		}
	case RebindSucceeded, RecoveryFailed, RecoveryExhausted:
		if t.phase != Recovering {
			return Scope{}, ErrTransition
		}
	default:
		return Scope{}, ErrTransition
	}
	if t.scope.Epoch == math.MaxUint64 {
		return Scope{}, ErrExhausted
	}
	t.scope.Epoch++
	t.clearEvidence()
	t.at = at
	switch signal {
	case RecoveryStarted:
		t.phase = Recovering
	case SecurityBlocked, RecoveryExhausted, BackendFailed:
		t.phase = Failed
	case Stopped:
		t.phase = Disconnected
	default:
		t.phase = Degraded
	}
	return t.scope, nil
}

// IssueProbe supersedes any outstanding ticket. Only one ticket is retained;
// delayed or duplicate results cannot restore a previous activation or epoch.
func (t *Tracker) IssueProbe(scope Scope, at time.Time) (Ticket, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.checkScope(scope); err != nil {
		return Ticket{}, err
	}
	if err := t.checkTime(at); err != nil {
		return Ticket{}, err
	}
	if t.terminal() || t.phase == Recovering || !t.authenticated {
		return Ticket{}, ErrTransition
	}
	if t.ordinal == math.MaxUint64 {
		return Ticket{}, ErrExhausted
	}
	t.ordinal++
	t.pending = t.ordinal
	t.probeAt = at
	t.at = at
	return Ticket{t, t.scope, t.ordinal}, nil
}

func (t *Tracker) CompleteProbe(ticket Ticket, outcome Outcome, at time.Time) error {
	_, err := t.CompleteProbeOutcome(ticket, outcome, at)
	return err
}

// CompleteProbeOutcome returns the actual accepted classification. In particular,
// a late apparent success is Unknown and must not be journalled as success.
func (t *Tracker) CompleteProbeOutcome(ticket Ticket, outcome Outcome, at time.Time) (Outcome, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if ticket.owner != t {
		return 0, ErrProbe
	}
	if err := t.checkScope(ticket.scope); err != nil {
		return 0, err
	}
	if ticket.ordinal == 0 || ticket.ordinal != t.pending {
		return 0, ErrProbe
	}
	if err := t.checkTime(at); err != nil {
		return 0, err
	}
	if outcome != Success && outcome != Failure && outcome != Unknown {
		return 0, ErrProbe
	}
	// An excessively late completion is not usable live evidence.
	if at.Sub(t.probeAt) > t.cfg.Freshness {
		outcome = Unknown
	}
	t.pending = 0
	t.probeAt = time.Time{}
	t.at = at
	if outcome != Success {
		t.streak = 0
		t.hasFailure = true
		return outcome, nil
	}
	if t.lastSuccess.IsZero() || at.Sub(t.lastSuccess) > t.cfg.Freshness {
		t.streak = 0
	}
	if t.streak < t.cfg.RequiredSuccesses {
		t.streak++
	}
	t.lastSuccess = at
	if t.streak >= t.cfg.RequiredSuccesses {
		t.hasFailure = false
		t.phase = Authenticated
	}
	return outcome, nil
}

// Read returns sampled health, never proof of continuous uptime or leak safety.
// Freshness expires at the configured inclusive age boundary. A pending probe
// cannot itself establish health; an expired pending probe invalidates evidence.
func (t *Tracker) Read(now time.Time) (Snapshot, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cfg.Freshness <= 0 {
		return Snapshot{}, ErrConfig
	}
	if err := t.checkTime(now); err != nil {
		return Snapshot{}, err
	}
	t.at = now
	if t.pending != 0 && now.Sub(t.probeAt) > t.cfg.Freshness {
		t.pending = 0
		t.probeAt = time.Time{}
		t.streak = 0
		t.hasFailure = true
	}
	fresh := !t.lastSuccess.IsZero() && now.Sub(t.lastSuccess) <= t.cfg.Freshness
	if !fresh && !t.lastSuccess.IsZero() {
		t.streak = 0
		t.hasFailure = true
	}
	state := t.phase
	if !t.terminal() && t.phase != Recovering {
		switch {
		case t.authenticated && fresh && !t.hasFailure && t.streak >= t.cfg.RequiredSuccesses:
			state = Operational
		case t.hasFailure || t.phase == Degraded:
			state = Degraded
		case t.authenticated:
			state = Authenticated
		default:
			state = Initialising
		}
	}
	return Snapshot{t.scope, state, t.authenticated, t.streak, t.lastSuccess, fresh && !t.hasFailure, t.pending != 0}, nil
}
