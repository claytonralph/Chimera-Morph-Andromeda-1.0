// SPDX-License-Identifier: Apache-2.0

// Package diagnostics records bounded, backend-neutral observations. It has no
// actuation authority, accepts no free-form diagnostic text, and does not infer
// tunnel health from handshakes, counters, or socket recovery alone.
package diagnostics

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"
)

const (
	SchemaVersion = 1
	MaxCapacity   = 4096
)

type Component string

const (
	Controller Component = "controller"
	Backend    Component = "backend"
	Carrier    Component = "carrier"
	Platform   Component = "platform"
	Security   Component = "security"
	Recovery   Component = "recovery"
	Probe      Component = "probe"
)

type Kind string

const (
	Started                Kind = "started"
	Stopped                Kind = "stopped"
	HandshakeObserved      Kind = "handshake_observed"
	ProbeSucceeded         Kind = "probe_succeeded"
	ProbeFailed            Kind = "probe_failed"
	ProbeUnknown           Kind = "probe_unknown"
	BackendFailed          Kind = "backend_failed"
	BackendDegraded        Kind = "backend_degraded"
	AuthenticationReported Kind = "authentication_reported"
	WorkerStopped          Kind = "worker_stopped"
	RecoveryStarted        Kind = "recovery_started"
	RebindSucceeded        Kind = "rebind_succeeded_unverified"
	RecoveryFailed         Kind = "recovery_failed"
	RecoveryExhausted      Kind = "recovery_exhausted"
	CountersObserved       Kind = "counters_observed"
	PolicyRejected         Kind = "policy_rejected"
	PlatformChanged        Kind = "platform_changed"
)

type Reason string

const (
	Timeout      Reason = "timeout"
	IOFailure    Reason = "io_failure"
	Unavailable  Reason = "unavailable"
	Cancelled    Reason = "cancelled"
	Unsupported  Reason = "unsupported"
	Unauthorized Reason = "unauthorized"
	Invalid      Reason = "invalid"
	Exhausted    Reason = "exhausted"
	Unknown      Reason = "unknown"
)

var (
	ErrCapacity   = errors.New("diagnostics capacity out of bounds")
	ErrGeneration = errors.New("invalid or stale diagnostic generation")
	ErrTime       = errors.New("invalid or out-of-order diagnostic timestamp")
	ErrEvent      = errors.New("invalid diagnostic event")
	ErrClosed     = errors.New("diagnostic generation is closed")
	ErrSequence   = errors.New("diagnostic sequence exhausted")
)

// Observation contains only allowlisted classifications and numeric measurements.
// Adapters must classify raw errors locally; never place secrets or addresses in
// enum values, counters, or timestamps. Generation is a local ordinal, not a
// profile identifier or authentication token. Time is observation time, not an
// inferred network event time.
type Observation struct {
	Generation     uint64
	At             time.Time
	Component      Component
	Kind           Kind
	Reason         Reason
	RxBytes        uint64
	TxBytes        uint64
	ExchangeMillis uint32
}

type Event struct {
	Sequence       uint64    `json:"sequence"`
	Generation     uint64    `json:"generation"`
	At             time.Time `json:"at_utc"`
	Component      Component `json:"component"`
	Kind           Kind      `json:"kind"`
	Reason         Reason    `json:"reason,omitempty"`
	Counters       *Counters `json:"counters,omitempty"`
	ExchangeMillis *uint32   `json:"exchange_ms,omitempty"`
}

type Counters struct {
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
}

// Snapshot is an isolated copy of the current generation. Evicted counts only
// accepted events displaced from the ring; rejected inputs are not observations.
// It intentionally has no healthy/qualified flag or continuous-uptime metric.
type Snapshot struct {
	Schema     int     `json:"schema"`
	Generation uint64  `json:"generation"`
	Closed     bool    `json:"closed"`
	Accepted   uint64  `json:"accepted"`
	Evicted    uint64  `json:"evicted"`
	Events     []Event `json:"events"`
}

// Journal is safe for concurrent writers and readers. New generations clear
// retained events and counters; delayed observations cannot enter a newer one.
// Use New; a zero value rejects all operations which would record events.
type Journal struct {
	mu                            sync.Mutex
	ring                          []Event
	head, size                    int
	generation, accepted, evicted uint64
	lastAt                        time.Time
	closed                        bool
}

func New(capacity int) (*Journal, error) {
	if capacity < 1 || capacity > MaxCapacity {
		return nil, ErrCapacity
	}
	return &Journal{ring: make([]Event, capacity)}, nil
}

// Begin starts a strictly newer generation. It deliberately does not preserve
// the old event buffer: callers can export it before beginning a new session.
func (j *Journal) Begin(generation uint64, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.ring) == 0 {
		return ErrCapacity
	}
	if generation == 0 || generation <= j.generation {
		return ErrGeneration
	}
	if !validTime(at) {
		return ErrTime
	}
	clear(j.ring)
	j.head, j.size, j.accepted, j.evicted = 0, 0, 0, 0
	j.generation, j.lastAt, j.closed = generation, at.UTC(), false
	j.appendLocked(Event{Generation: generation, At: at.UTC(), Component: Controller, Kind: Started})
	return nil
}

// Record accepts only validated observations of the current open generation.
// It rejects backwards timestamps and treats equal timestamps as distinct
// events, ordered by sequence. Producers should stamp at the point of admission
// or handle ErrTime; this journal is not a distributed clock reconciler.
func (j *Journal) Record(o Observation) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.checkLocked(o.Generation, o.At); err != nil {
		return err
	}
	if !validObservation(o) {
		return ErrEvent
	}
	e := Event{Generation: o.Generation, At: o.At.UTC(), Component: o.Component, Kind: o.Kind, Reason: o.Reason}
	if o.Kind == CountersObserved {
		e.Counters = &Counters{RxBytes: o.RxBytes, TxBytes: o.TxBytes}
	}
	if o.Kind == ProbeSucceeded {
		v := o.ExchangeMillis
		e.ExchangeMillis = &v
	}
	j.appendLocked(e)
	return nil
}

// End records the final stop and prevents later observations for this generation.
func (j *Journal) End(generation uint64, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.checkLocked(generation, at); err != nil {
		return err
	}
	j.appendLocked(Event{Generation: generation, At: at.UTC(), Component: Controller, Kind: Stopped})
	j.closed = true
	return nil
}

func (j *Journal) checkLocked(generation uint64, at time.Time) error {
	if len(j.ring) == 0 {
		return ErrCapacity
	}
	if generation == 0 || generation != j.generation {
		return ErrGeneration
	}
	if j.closed {
		return ErrClosed
	}
	if !validTime(at) || at.Before(j.lastAt) {
		return ErrTime
	}
	if j.accepted == ^uint64(0) {
		return ErrSequence
	}
	return nil
}

func validTime(t time.Time) bool {
	return !t.IsZero() && t.Year() >= 1 && t.UTC().Year() >= 1 && t.UTC().Year() <= 9999
}

func validObservation(o Observation) bool {
	switch o.Component {
	case Controller, Backend, Carrier, Platform, Security, Recovery, Probe:
	default:
		return false
	}
	switch o.Kind {
	case HandshakeObserved, AuthenticationReported, ProbeSucceeded, ProbeFailed, ProbeUnknown, BackendFailed, BackendDegraded, WorkerStopped, RecoveryStarted, RebindSucceeded, RecoveryFailed, RecoveryExhausted, CountersObserved, PolicyRejected, PlatformChanged:
	default:
		return false
	}
	switch o.Kind {
	case ProbeFailed, ProbeUnknown, BackendFailed, BackendDegraded, WorkerStopped, RecoveryFailed, RecoveryExhausted, PolicyRejected:
		switch o.Reason {
		case Timeout, IOFailure, Unavailable, Cancelled, Unsupported, Unauthorized, Invalid, Exhausted, Unknown:
		default:
			return false
		}
	default:
		if o.Reason != "" {
			return false
		}
	}
	if o.Kind != CountersObserved && (o.RxBytes != 0 || o.TxBytes != 0) {
		return false
	}
	if o.Kind != ProbeSucceeded && o.ExchangeMillis != 0 {
		return false
	}
	return true
}

func (j *Journal) appendLocked(e Event) {
	j.accepted++
	e.Sequence = j.accepted
	j.lastAt = e.At
	if j.size < len(j.ring) {
		j.ring[(j.head+j.size)%len(j.ring)] = e
		j.size++
	} else {
		j.ring[j.head] = e
		j.head = (j.head + 1) % len(j.ring)
		j.evicted++
	}
}

func (j *Journal) Snapshot() Snapshot {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := Snapshot{Schema: SchemaVersion, Generation: j.generation, Closed: j.closed, Accepted: j.accepted, Evicted: j.evicted, Events: make([]Event, 0, j.size)}
	for i := 0; i < j.size; i++ {
		e := j.ring[(j.head+i)%len(j.ring)]
		if e.Counters != nil {
			c := *e.Counters
			e.Counters = &c
		}
		if e.ExchangeMillis != nil {
			v := *e.ExchangeMillis
			e.ExchangeMillis = &v
		}
		s.Events = append(s.Events, e)
	}
	return s
}

// WriteBundle writes a bounded ZIP to a caller-owned destination. It serialises
// one consistent snapshot, never scans disk or reads logs/configuration. Only a
// fixed safe entry name is used. On an error, the caller must discard the output;
// atomic persistence and file permissions belong to the host application.
func (j *Journal) WriteBundle(w io.Writer) error {
	if w == nil {
		return errors.New("nil diagnostic bundle writer")
	}
	s := j.Snapshot()
	z := zip.NewWriter(w)
	f, err := z.Create("diagnostics.json")
	if err == nil {
		err = json.NewEncoder(f).Encode(s)
	}
	closeErr := z.Close()
	if err != nil {
		return err
	}
	return closeErr
}
