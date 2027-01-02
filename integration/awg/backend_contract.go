// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	c "chimera.dev/contracts"
	"context"
	"errors"
	"sync"
	"time"
)

// ContractBackend adapts an exclusively owned Manager. Host composition retains
// responsibility for authorisation, configuration validation and native resources.
// The Manager owns peer setup and recovery. Configured native Morph/Genome
// execution is negotiated independently of generic peer/packet actuation.
type ContractBackend struct {
	mu              sync.Mutex
	manager         *Manager
	nativeExecution c.Capability // immutable, validated profile opt-in
	connect         func() error
	generation      c.Generation
	active, closed  bool
	stopErr         error
	operationErr    error // compatibility detail stays inside this adapter
	captureDetail   bool
	events          []c.Event
	recovery        *receiveRecovery
	recoveryCursor  uint64
	eventGap        bool
}

// NewContractBackend transfers exclusive use of a fresh Manager to this adapter.
// Do not call Manager operations concurrently or separately after transfer.
// The profile remains private to the compatibility adapter.
func NewContractBackend(m *Manager, profile, iface string) *ContractBackend {
	return &ContractBackend{manager: m, nativeExecution: m.nativeExecutionForProfile(profile), connect: func() error { return m.Connect(profile, iface) }}
}

var _ c.Backend = (*ContractBackend)(nil)
var _ c.EventSource = (*ContractBackend)(nil)

func (b *ContractBackend) Capabilities() c.Capabilities {
	return c.Capabilities{Supported: c.CapabilityEvents | b.nativeExecution}
}
func (b *ContractBackend) event(kind c.EventKind, state c.State) {
	if len(b.events) >= 4096 {
		b.eventGap = true
		return
	}
	b.events = append(b.events, c.Event{Generation: b.generation, Sequence: uint64(len(b.events) + 1), Kind: kind, State: state})
}

// Import actual recovery transitions, including those that occurred entirely
// between health samples. Never infer success from a rebound or counter.
func (b *ContractBackend) syncRecovery() {
	if b.recovery == nil || b.eventGap {
		return
	}
	states, cursor, ok := b.recovery.Transitions(b.recoveryCursor)
	if !ok {
		b.eventGap = true
		return
	}
	b.recoveryCursor = cursor
	for _, state := range states {
		switch state {
		case rxRecovering:
			b.event(c.EventHealthChanged, c.StateRecovering)
		case rxRebound:
			b.event(c.EventHealthChanged, c.StateReboundUnverified)
		case rxFailed:
			b.event(c.EventHealthChanged, c.StateFailed)
		case 0: // Aborted attempt, no claim of restored connectivity.
		default:
			b.eventGap = true
		}
	}
}
func (b *ContractBackend) Start(ctx context.Context, g c.Generation, required c.Capability) error {
	if ctx == nil {
		return errors.New("backend context required")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return e
	}
	if b.closed {
		return c.ErrClosed
	}
	if g == 0 {
		return c.ErrInvalidGeneration
	}
	if g <= b.generation {
		return c.ErrStaleGeneration
	}
	if b.active {
		return c.ErrActive
	}
	if e := c.CheckCapabilities(b, required); e != nil {
		return e
	}
	b.generation = g
	b.events = nil
	b.recovery, b.recoveryCursor, b.eventGap = nil, 0, false
	if b.stopErr != nil {
		b.event(c.EventFailed, c.StateFailed)
		return b.stopErr
	}
	b.operationErr = nil
	b.manager.mu.Lock()
	previousDevice := b.manager.dev
	b.manager.mu.Unlock()
	if e := b.connect(); e != nil {
		if b.manager.Status().CleanupUnconfirmed() {
			b.stopErr = c.ErrBackendFailure
		}
		// A failed ordinary direct admission can still leave a newly acquired
		// device behind. Retire only that device, never an earlier owner or a
		// session whose protected or carrier owner must coordinate teardown.
		b.manager.mu.Lock()
		partialDirect := previousDevice == nil && b.manager.dev != nil &&
			b.manager.carrier == nil && !b.manager.fullTunnel
		b.manager.mu.Unlock()
		if partialDirect {
			cleanupErr := b.manager.Disconnect()
			b.manager.mu.Lock()
			// A contradictory admission result remains sticky even when the
			// immediate compensation succeeds; do not allow replacement.
			uncertainty := b.manager.recordCleanupFailure(errors.New("failed admission reported an owned device; recovery required"))
			b.manager.mu.Unlock()
			e = errors.Join(e, cleanupErr, uncertainty)
			b.stopErr = c.ErrBackendFailure
		}
		if b.captureDetail {
			b.operationErr = e
		}
		b.event(c.EventFailed, c.StateFailed)
		return c.ErrBackendFailure
	}
	// Do not accept a session whose actual execution configuration differs
	// from the immutable profile used during capability negotiation.
	b.manager.mu.Lock()
	installed := b.manager.installedNativeExecutionLocked()
	live := b.manager.dev != nil && b.manager.core != nil && !b.manager.core.closed.Load()
	if live {
		if done := b.manager.dev.Wait(); done == nil {
			live = false
		} else {
			select {
			case <-done:
				live = false
			default:
			}
		}
	}
	b.recovery = b.manager.rxRecovery
	b.manager.mu.Unlock()
	if !live || installed != b.nativeExecution {
		e := b.manager.Disconnect()
		b.syncRecovery()
		b.recovery = nil
		if e != nil {
			b.stopErr = c.ErrBackendFailure
		}
		if b.captureDetail {
			cause := errors.New("native execution configuration mismatch")
			if !live {
				cause = errors.New("backend startup has no live owned device")
			}
			b.operationErr = errors.Join(cause, e)
		}
		b.event(c.EventFailed, c.StateFailed)
		return c.ErrBackendFailure
	}
	b.active = true
	b.event(c.EventStarted, c.StateInitialised)
	return nil
}
func (b *ContractBackend) stop() error {
	if !b.active {
		return b.stopErr
	}
	b.active = false
	e := b.manager.Disconnect()
	b.syncRecovery()
	b.recovery = nil
	if e != nil {
		if b.captureDetail {
			b.operationErr = e
		}
		b.stopErr = c.ErrBackendFailure
		b.event(c.EventFailed, c.StateFailed)
		return b.stopErr
	}
	b.event(c.EventStopped, c.StateDisconnected)
	return nil
}
func (b *ContractBackend) Stop(ctx context.Context, g c.Generation) error {
	if ctx == nil {
		return errors.New("backend context required")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return e
	}
	if g == 0 || g != b.generation {
		return c.ErrStaleGeneration
	}
	return b.stop()
}
func (b *ContractBackend) Close(ctx context.Context) error {
	if ctx == nil {
		return errors.New("backend context required")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return e
	}
	if b.closed {
		return b.stopErr
	}
	b.closed = true
	b.connect = nil // release the retained profile reference
	// Disconnect also releases pending preconfigured resources on a never-started manager.
	if !b.active {
		if e := b.manager.Disconnect(); e != nil {
			if b.captureDetail {
				b.operationErr = errors.Join(b.operationErr, e)
			}
			b.stopErr = c.ErrBackendFailure
		}
		return b.stopErr
	}
	return b.stop()
}
func (b *ContractBackend) Health(ctx context.Context, g c.Generation) (c.Health, error) {
	if ctx == nil {
		return c.Health{}, errors.New("backend context required")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return c.Health{}, e
	}
	if g == 0 || g != b.generation {
		return c.Health{}, c.ErrStaleGeneration
	}
	h := c.Health{Generation: g, State: c.StateDisconnected}
	if b.stopErr != nil {
		h.State = c.StateFailed
		return h, nil
	}
	if !b.active {
		if len(b.events) > 0 && b.events[len(b.events)-1].Kind == c.EventFailed {
			h.State = c.StateFailed
		}
		return h, nil
	}
	s := b.manager.Status()
	h.State = c.StateDegraded // unknown states must not imply readiness
	h.LocalRXBytes = s.RxBytes
	h.LocalTXBytes = s.TxBytes
	h.CountersAvailable = s.ConnectionState != "status_unavailable" && s.ConnectionState != "backend_stopped"
	if s.LastHandshakeUnix > 0 {
		h.AuthenticatedAt = time.Unix(s.LastHandshakeUnix, 0)
	}
	switch s.ConnectionState {
	case "awaiting_handshake", "listening", "second_server_waiting":
		h.State = c.StateInitialised
	case "authenticated":
		h.State = c.StateAuthenticated
	case "receive_recovering", "carrier_connecting":
		h.State = c.StateRecovering
	case "receive_rebound_unverified":
		h.State = c.StateReboundUnverified
	case "receive_recovery_failed", "backend_stopped", "carrier_stopped", "cleanup_failed":
		h.State = c.StateFailed
	case "handshake_stale", "no_handshake", "partially_authenticated", "status_unavailable", "second_server_silent":
		h.State = c.StateDegraded
	}
	return h, nil
}
func (b *ContractBackend) Events(ctx context.Context, g c.Generation, after uint64) ([]c.Event, error) {
	if ctx == nil {
		return nil, errors.New("backend context required")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if g == 0 || g != b.generation {
		return nil, c.ErrStaleGeneration
	}
	b.syncRecovery()
	if b.eventGap || after > uint64(len(b.events)) {
		return nil, c.ErrEventGap
	}
	return append([]c.Event(nil), b.events[after:]...), nil
}

// PeerHandshakes is read-only, generation-bound handshake evidence for the
// Core session collector: the completion time of each peer's most recent
// cryptographic handshake on the current device. It grants no lifecycle,
// peer or key authority.
func (b *ContractBackend) PeerHandshakes(ctx context.Context, g c.Generation) ([]time.Time, error) {
	if ctx == nil {
		return nil, errors.New("backend context required")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if g == 0 || g != b.generation {
		return nil, c.ErrStaleGeneration
	}
	if !b.active || b.stopErr != nil {
		return nil, c.ErrInactive
	}
	return b.manager.peerHandshakes()
}
