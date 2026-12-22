// SPDX-License-Identifier: Apache-2.0

// Package chimeramorph provides bounded, opt-in authenticated-data padding.
package genome

import (
	"sync"
	"sync/atomic"
	"time"
)

// MaxHourlyBudgetBytes caps the optional Genome padding byte budget to 1 GiB.
// Zero means disabled. The limit applies only to optional Chimera bytes, not
// the encrypted inner packets or existing AmneziaWG transport padding.
const MaxHourlyBudgetBytes uint64 = 1 << 30

// HourlyBudget is a per-peer, concurrency-safe fixed-window safety governor.
// The clock is monotonic when the caller uses time.Now(); no background timers.
// A new hour starts when the first attempted padding occurs after expiry.
// It must not be copied after first use.
type HourlyBudget struct {
	mu      sync.Mutex
	started time.Time
	used    uint64
	// A zero timestamp is a valid caller-supplied clock reading.
	windowReady bool
	// Token-bucket state lives under the same lock as the hourly counter.
	// Existing credits survive operator limit changes (no toggle refill).
	tokenReady     bool
	tokens         uint64
	tokenAt        time.Time
	tokenPart      uint64 // fractional byte numerator, in 1e-9 units
	tokenRate      uint64 // effective rate for tokenAt and subsequent elapsed time
	tokenCapacity  uint64 // current capacity, including zero (disabled)
	tokenPolicySet bool   // explicit UAPI configuration or legacy first reservation
}

// MaxTokenCapacityBytes caps per-peer optional padding burst capacity.
// The refill rate is separately bounded, in bytes per second.
const (
	MaxTokenCapacityBytes        uint64 = 1 << 30
	MaxTokenRefillBytesPerSecond uint64 = 1 << 20
)

// ReserveDevicePolicies is the device packet fast path. The token policy is
// read from the device configuration once, at the first reservation, and kept
// under this lock. A token capacity of zero leaves the token bucket off; the
// hourly ceiling still applies.
func (b *HourlyBudget) ReserveDevicePolicies(now time.Time, requested int, hourlyMax, capacity, rate *atomic.Uint64) int {
	if requested <= 0 {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.tokenPolicySet {
		b.setTokenPolicyLocked(now, capacity.Load(), rate.Load(), false)
	}
	return b.reserveWithPolicyLocked(now, requested, hourlyMax.Load(), b.tokenCapacity, b.tokenRate)
}

// apply policy under the accounting mutex. settle=true means the true change
// time is known (UAPI). For legacy atomic-snapshot callers it is unknown,
// so discarding the intervening refill is the conservative alternative.
func (b *HourlyBudget) setTokenPolicyLocked(now time.Time, capacity, rate uint64, settle bool) {
	if capacity > MaxTokenCapacityBytes {
		capacity = MaxTokenCapacityBytes
	}
	if rate > MaxTokenRefillBytesPerSecond {
		rate = MaxTokenRefillBytesPerSecond
	}
	if b.tokenPolicySet && b.tokenCapacity == capacity && b.tokenRate == rate {
		return
	}
	if b.tokenReady {
		if now.Before(b.tokenAt) {
			now = b.tokenAt
		}
		if settle && b.tokenCapacity != 0 {
			b.refillTokensLocked(now, b.tokenCapacity)
		} else {
			b.tokenAt = now
		}
	}
	b.tokenPolicySet = true
	b.tokenCapacity = capacity
	b.tokenRate = rate
	if capacity == 0 {
		b.tokenPart = 0
	} // no fractional refill while disabled
	if b.tokenReady && capacity > 0 && b.tokens > capacity {
		b.tokens = capacity
	}
}

func (b *HourlyBudget) reserveWithPolicyLocked(now time.Time, requested int, hourlyMax, capacity, rate uint64) int {
	if hourlyMax > MaxHourlyBudgetBytes {
		hourlyMax = MaxHourlyBudgetBytes
	}
	if capacity > MaxTokenCapacityBytes {
		capacity = MaxTokenCapacityBytes
	}
	if rate > MaxTokenRefillBytesPerSecond {
		rate = MaxTokenRefillBytesPerSecond
	}
	// Apply the hourly window without deducting yet. An older event cannot
	// accidentally rewind the window or replenish its tokens.
	if hourlyMax != 0 {
		if !b.windowReady {
			b.windowReady = true
			b.started, b.used = now, 0
		} else if now.Before(b.started) {
			return 0
		} else if now.Sub(b.started) >= time.Hour {
			b.started, b.used = now, 0
		}
		if b.used >= hourlyMax || uint64(requested) > hourlyMax-b.used {
			return 0
		}
	}
	if capacity != 0 {
		if !b.tokenReady {
			b.tokenReady, b.tokens, b.tokenAt = true, capacity, now
			b.tokenPart, b.tokenRate = 0, rate
		} else {
			if now.Before(b.tokenAt) {
				return 0
			}
			b.refillTokensLocked(now, capacity)
		}
		if b.tokens > capacity {
			b.tokens = capacity
		}
		if uint64(requested) > b.tokens {
			return 0
		}
		b.tokens -= uint64(requested)
	}
	if hourlyMax != 0 {
		b.used += uint64(requested)
	}
	return requested
}

// refillTokensLocked conservatively uses integer nanoseconds with a saved
// remainder, avoiding overflow and floating-point round-up near budget edges.
// Called only with b.mu held and monotone timestamps.
func (b *HourlyBudget) refillTokensLocked(now time.Time, capacity uint64) {
	if b.tokens >= capacity {
		b.tokens, b.tokenPart, b.tokenAt = capacity, 0, now
		return
	}
	if b.tokenRate == 0 {
		b.tokenAt = now
		return
	}
	elapsed := now.Sub(b.tokenAt)
	sec := uint64(elapsed / time.Second)
	ns := uint64(elapsed % time.Second)
	// Sufficient elapsed whole seconds can saturate without multiplication.
	if sec > capacity/b.tokenRate {
		b.tokens, b.tokenPart, b.tokenAt = capacity, 0, now
		return
	}
	whole := sec * b.tokenRate
	fraction := ns*b.tokenRate + b.tokenPart // max < 1e9*1MiB + 1e9
	whole += fraction / uint64(time.Second)
	if whole >= capacity-b.tokens {
		b.tokens, b.tokenPart = capacity, 0
	} else {
		b.tokens += whole
		b.tokenPart = fraction % uint64(time.Second)
	}
	b.tokenAt = now
}

// Snapshot returns non-sensitive local test/diagnostic counters.
func (b *HourlyBudget) Snapshot() (used uint64, started time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used, b.started
}
