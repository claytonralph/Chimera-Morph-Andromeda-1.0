// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package faultlab

import (
	"errors"
	"math"
	"sync"
)

type Side uint8

const (
	Client Side = iota + 1
	Server
)

func validSide(s Side) bool { return s == Client || s == Server }

type DropReason uint8

const (
	Delivered DropReason = iota + 1
	PathDown
	ReceiverStopped
)

var (
	ErrSide          = errors.New("invalid fixture endpoint")
	ErrFaultCount    = errors.New("invalid fixture fault count")
	ErrRebind        = errors.New("injected socket open failure")
	ErrLimit         = errors.New("fixture counter exhausted")
	ErrUninitialised = errors.New("fixture must be constructed with NewLink")
)

const MaxInjectedFailures = 10000

type Endpoint struct {
	// PathUp describes packets sent FROM this endpoint; ReceiverUp describes
	// the ability to accept packets sent TO this endpoint.
	PathUp, ReceiverUp                      bool
	OpensToFail                             uint32
	RebindAttempts, Sent, Received, Dropped uint64
}

type Snapshot struct{ Client, Server Endpoint }

// Link is an in-memory two-endpoint fixture, not a VPN, a recovery engine, or a
// network emulator. Each Send is one abstract delivery attempt with no payload.
// It intentionally has no automatic retry, policy, key, timer, or socket logic.
// Concurrent calls are serialised, but ordering of simultaneous calls is not
// deterministic; use Run for a reproducible ordering. Do not copy after use.
type Link struct {
	mu        sync.Mutex
	ready     bool
	endpoints [2]Endpoint
}

func NewLink() *Link {
	return &Link{ready: true, endpoints: [2]Endpoint{{PathUp: true, ReceiverUp: true}, {PathUp: true, ReceiverUp: true}}}
}
func (l *Link) endpoint(s Side) (*Endpoint, error) {
	if !l.ready {
		return nil, ErrUninitialised
	}
	if !validSide(s) {
		return nil, ErrSide
	}
	return &l.endpoints[s-1], nil
}
func (l *Link) SetPath(from Side, up bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, err := l.endpoint(from)
	if err != nil {
		return err
	}
	e.PathUp = up
	return nil
}
func (l *Link) StopReceiver(side Side) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, err := l.endpoint(side)
	if err != nil {
		return err
	}
	e.ReceiverUp = false
	return nil
}

// FailNextOpens replaces the number of future explicitly requested Rebind calls
// that will fail. It does not affect a currently live receiver.
func (l *Link) FailNextOpens(side Side, n uint32) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, err := l.endpoint(side)
	if err != nil {
		return err
	}
	if n > MaxInjectedFailures {
		return ErrFaultCount
	}
	e.OpensToFail = n
	return nil
}

// Rebind is a single simulated socket open attempt, triggered by the caller.
// A failed open leaves the receiver stopped. A successful open does not repair
// a network path. The fixture never schedules recovery by itself.
func (l *Link) Rebind(side Side) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, err := l.endpoint(side)
	if err != nil {
		return err
	}
	if e.RebindAttempts == math.MaxUint64 {
		return ErrLimit
	}
	e.RebindAttempts++
	if e.OpensToFail > 0 {
		e.OpensToFail--
		e.ReceiverUp = false
		return ErrRebind
	}
	e.ReceiverUp = true
	return nil
}

// Send models one packet sent towards the opposite endpoint. Sent includes
// dropped packets. Dropped belongs to the sender; Received to the destination.
// Path failure takes precedence over receiver failure. Counters do not wrap.
func (l *Link) Send(from Side) (DropReason, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, err := l.endpoint(from)
	if err != nil {
		return 0, err
	}
	dst := &l.endpoints[2-from]
	reason := Delivered
	if !e.PathUp {
		reason = PathDown
	} else if !dst.ReceiverUp {
		reason = ReceiverStopped
	}
	if e.Sent == math.MaxUint64 || (reason == Delivered && dst.Received == math.MaxUint64) || (reason != Delivered && e.Dropped == math.MaxUint64) {
		return 0, ErrLimit
	}
	e.Sent++
	if reason == Delivered {
		dst.Received++
	} else {
		e.Dropped++
	}
	return reason, nil
}
func (l *Link) Snapshot() Snapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	return Snapshot{Client: l.endpoints[0], Server: l.endpoints[1]}
}
