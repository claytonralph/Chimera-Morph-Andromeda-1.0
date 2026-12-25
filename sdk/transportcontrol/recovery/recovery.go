// SPDX-License-Identifier: Apache-2.0

// Package recovery owns backend-neutral receive failure recovery policy.
package recovery

import (
	"sync"
	"sync/atomic"
	"time"
)

const (
	Recovering        uint32 = 1
	Exhausted         uint32 = 2
	ReboundUnverified uint32 = 3
)

// Device is a backend-neutral lifecycle contract. Implementations must reject stale generations.
type Device interface {
	Generation() uint64
	Recover(uint64) (uint64, bool, error)
	Done() <-chan struct{}
}

type Recovery struct {
	dev                Device
	logf               func(string, ...any)
	mu                 sync.Mutex // serializes notifications and retry attempts; not used by status
	state              atomic.Uint32
	historyMu          sync.Mutex // independent of retry cooldown
	history            [64]uint32
	historySequence    uint64
	inboundAfterRebind atomic.Uint64
	inbound            func() uint64
	attempts           []time.Time
	minGap, window     time.Duration
	max                int
}

// New installs the fixed production recovery budget. The inbound function returns
// locally observed inbound packet count, not proof of end-to-end reachability.
func New(dev Device, logf func(string, ...any), inbound func() uint64) *Recovery {
	return &Recovery{dev: dev, logf: logf, inbound: inbound, minGap: 2 * time.Second, window: 5 * time.Minute, max: 5}
}

// State is the current recovery state (zero means no recovery underway).
func (r *Recovery) State() uint32 { return r.state.Load() }

// Transitions returns the exact state transitions since a cursor. The fixed
// ring is separate from the recovery mutex, so observation never waits for a
// socket retry or cooldown. An overwritten or invalid cursor fails explicitly.
func (r *Recovery) Transitions(after uint64) (states []uint32, cursor uint64, ok bool) {
	r.historyMu.Lock()
	defer r.historyMu.Unlock()
	cursor = r.historySequence
	if after > cursor || cursor-after > uint64(len(r.history)) {
		return nil, cursor, false
	}
	states = make([]uint32, 0, cursor-after)
	for i := after; i < cursor; i++ {
		states = append(states, r.history[i%uint64(len(r.history))])
	}
	return states, cursor, true
}

// Only the serialised recovery owner writes state. Record the transition
// before publishing the new atomic snapshot, so no fast transition is lost.
func (r *Recovery) setState(state uint32) {
	r.historyMu.Lock()
	defer r.historyMu.Unlock()
	if r.state.Load() == state {
		return
	}
	r.history[r.historySequence%uint64(len(r.history))] = state
	r.historySequence++
	r.state.Store(state)
}

// InboundBaseline is the packet count at successful rebind, not delivery evidence.
func (r *Recovery) InboundBaseline() uint64 { return r.inboundAfterRebind.Load() }

// current observes lifecycle state; the backend still enforces the generation
// under its own lifecycle locks. This is not an atomic lifecycle lease.
func (r *Recovery) current(generation uint64) bool {
	select {
	case <-r.dev.Done():
		return false
	default:
		return generation == r.dev.Generation()
	}
}

// Generation checks are repeated by the backend under its lifecycle locks.
// A new-generation stop during cooldown waits; a stale stop is ignored.
// Failed opens are retried using the updated generation, within the same budget.
func (r *Recovery) OnStopped(generation uint64, receiver string, cause error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state.Load() == Exhausted || generation != r.dev.Generation() {
		return
	}
	r.setState(Recovering)
	r.logf("Unexpected receive stop (%s): %v", receiver, cause)
	for {
		select {
		case <-r.dev.Done():
			r.setState(0)
			return
		default:
		}
		if generation != r.dev.Generation() {
			r.setState(0)
			return
		}
		now := time.Now()
		kept := r.attempts[:0]
		for _, t := range r.attempts {
			if now.Sub(t) < r.window {
				kept = append(kept, t)
			}
		}
		r.attempts = kept
		if len(kept) >= r.max {
			r.setState(Exhausted)
			r.logf("Receive recovery giving up after %d attempts", r.max)
			return
		}
		if len(kept) > 0 {
			if delay := r.minGap - now.Sub(kept[len(kept)-1]); delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
				case <-r.dev.Done():
					timer.Stop()
					r.setState(0)
					return
				}
			}
		}
		// Cooldown can outlive the requesting generation.
		if !r.current(generation) {
			r.setState(0)
			return
		}
		next, applied, err := r.dev.Recover(generation)
		if !applied {
			r.setState(0)
			return
		}
		r.attempts = append(r.attempts, time.Now())
		if err == nil {
			if !r.current(next) {
				r.setState(0)
				return
			}
			if r.inbound != nil {
				baseline := r.inbound()
				if !r.current(next) {
					r.setState(0)
					return
				}
				r.inboundAfterRebind.Store(baseline)
			}
			r.setState(ReboundUnverified)
			r.logf("UDP sockets rebound; verify fresh traffic")
			return
		}
		r.logf("Receive recovery rebind failed: %v", err)
		generation = next
	}
}
