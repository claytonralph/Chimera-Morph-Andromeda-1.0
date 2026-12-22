// SPDX-License-Identifier: Apache-2.0

// Package chimeramorph supports opt-in, sender-only transport policies.
package chimeramorph

import (
	"sync"
	"time"
)

// MaxTimingJitterUS and MaxTimingGapUS cap optional timing overhead on a
// single data-only outbound batch. The caller must never pace handshakes or
// keepalive batches. Actual scheduler wake-up latency is OS-dependent.
const (
	MaxTimingJitterUS     uint32 = 2000
	MaxTimingGapUS        uint32 = 5000
	DefaultTimingJitterUS uint32 = 500
	DefaultTimingGapUS    uint32 = 1000
	// MaxTimingMinSleepUS bounds the optional low-latency pacing policy.
	// Zero (the default) preserves legacy pacing behavior.
	MaxTimingMinSleepUS uint32 = 5000
	// Experimental active waiting consumes a CPU core during each chosen wait.
	// Bounded to 250us per data-only batch, disabled by default.
	MaxTimingPrecisionSpinUS uint32 = 250
)

// MaxOptionalQueueDelay is a cap on additional *requested* queue delay
// (time spent awaiting the sequential sender plus requested pacing). It is
// not a hard on-wire latency guarantee; OS scheduling and I/O may exceed it.
const MaxOptionalQueueDelay = 5 * time.Millisecond

// BoundQueueDelay skips artificial pacing when an encrypted batch is already
// queued too long. A missing or future queue timestamp fails open for delivery
// (zero optional delay), rather than postponing a packet. Never drops data.
func BoundQueueDelay(enqueuedAt, now time.Time, requested time.Duration) time.Duration {
	if requested <= 0 || enqueuedAt.IsZero() || now.Before(enqueuedAt) {
		return 0
	}
	age := now.Sub(enqueuedAt)
	if age >= MaxOptionalQueueDelay {
		return 0
	}
	remaining := MaxOptionalQueueDelay - age
	if requested > remaining {
		return remaining
	}
	return requested
}

// TimingController is per peer and protects its pacing state against Stop,
// Start, and control-plane resets. There is only one sequential sender per peer.
// The controller does not alter authenticated payloads or packet ordering.
type TimingController struct {
	mu               sync.Mutex
	lastAttempt      time.Time
	epoch            uint64
	requestedBatches uint64
	requestedDelayUS uint64
	actualSleepNS    uint64
	skippedShort     uint64
	precisionSpins   uint64
	precisionSpinNS  uint64
}

// Plan returns a delay in microseconds. The effective delay is the maximum
// of optional jitter and the remaining inter-batch gap, not their sum. The
// delay is always within MaxTimingGapUS, even for reversed timestamps.
// Negative/invalid settings fail closed to a zero-delay policy.
func (c *TimingController) Plan(now time.Time, jitterUS, gapUS, sample uint32) time.Duration {
	delay, _ := c.PlanWithEpoch(now, jitterUS, gapUS, sample)
	return delay
}

// PlanWithEpoch returns a controller epoch alongside the planned delay.
// In-flight completions from before Reset may not arm the new schedule.
func (c *TimingController) PlanWithEpoch(now time.Time, jitterUS, gapUS, sample uint32) (time.Duration, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	epoch := c.epoch
	if jitterUS > MaxTimingJitterUS || gapUS > MaxTimingGapUS {
		return 0, epoch
	}
	delayUS := uint32(0)
	if jitterUS > 0 {
		delayUS = sample % (jitterUS + 1)
	}
	if gapUS > 0 && !c.lastAttempt.IsZero() {
		elapsed := now.Sub(c.lastAttempt)
		if elapsed < 0 { // Clock reversal: do not trust the stale attempt.
			elapsed = 0
		}
		required := time.Duration(gapUS) * time.Microsecond
		if elapsed < required {
			remaining := uint32((required - elapsed + time.Microsecond - 1) / time.Microsecond)
			if remaining > delayUS {
				delayUS = remaining
			}
		}
	}
	if delayUS > MaxTimingGapUS {
		delayUS = MaxTimingGapUS
	}
	return time.Duration(delayUS) * time.Microsecond, epoch
}

// RecordAttempt observes a real send attempt, not a planned time. It is called
// after a SendBuffers call, even if a socket error occurs, but never for a
// handshake or keepalive-only batch. A stale timestamp cannot move it backward.
func (c *TimingController) RecordAttempt(now time.Time) {
	c.mu.Lock()
	if c.lastAttempt.IsZero() || now.After(c.lastAttempt) {
		c.lastAttempt = now
	}
	c.mu.Unlock()
}

// RecordAttemptForEpoch discards send completions from a previous timing
// epoch, even when Reset raced with an in-flight transmission.
func (c *TimingController) RecordAttemptForEpoch(now time.Time, epoch uint64) {
	c.mu.Lock()
	if c.epoch == epoch && (c.lastAttempt.IsZero() || now.After(c.lastAttempt)) {
		c.lastAttempt = now
	}
	c.mu.Unlock()
}

// SelectTimingSleep skips optional pacing shorter than the configured minimum.
// A zero threshold leaves the planned sleep unchanged, preserving V11.50.
// This is an explicitly different timing policy, not equivalent obfuscation.
func SelectTimingSleep(planned time.Duration, minSleepUS uint32) (time.Duration, bool) {
	if planned <= 0 {
		return 0, false
	}
	if minSleepUS > MaxTimingMinSleepUS {
		return planned, false // fail safe to legacy behavior for invalid value
	}
	if minSleepUS > 0 && planned < time.Duration(minSleepUS)*time.Microsecond {
		return 0, true
	}
	return planned, false
}

// RecordDelay counts requested sleep time, which is not an actual packet
// delivery timestamp and does not prove a network-level pacing improvement.
func (c *TimingController) RecordDelay(delay time.Duration) {
	c.RecordMeasuredDelay(delay, 0) // Legacy counter path (no real measurement).
}

// RecordMeasuredDelay records both requested and observed time.Sleep durations.
// These are sender-side durations, not network delivery latency.
func (c *TimingController) RecordMeasuredDelay(requested, elapsed time.Duration) {
	if requested <= 0 {
		return
	}
	if elapsed < 0 {
		elapsed = 0
	}
	c.mu.Lock()
	c.requestedBatches = saturatedTimingAdd(c.requestedBatches, 1)
	c.requestedDelayUS = saturatedTimingAdd(c.requestedDelayUS, uint64(requested/time.Microsecond))
	c.actualSleepNS = saturatedTimingAdd(c.actualSleepNS, uint64(elapsed))
	c.mu.Unlock()
}

// PrecisionSpinEligible only selects explicitly enabled short delays. A zero
// limit preserves the original time.Sleep path. The 250us bound is a CPU
// consumption guard, not a scheduling latency guarantee.
func PrecisionSpinEligible(planned time.Duration, spinUS uint32) bool {
	return planned > 0 && spinUS > 0 && spinUS <= MaxTimingPrecisionSpinUS &&
		planned <= time.Duration(spinUS)*time.Microsecond
}

// PrecisionSpinWait busy-waits until the monotonic deadline. This deliberately
// trades CPU for fewer timer wake-up overshoots. It MUST be called only after
// PrecisionSpinEligible and on the sequential data-only sender. It neither
// assures an upper bound nor guarantees that wire-visible timing is private.
func PrecisionSpinWait(planned time.Duration) time.Duration {
	start := time.Now()
	deadline := start.Add(planned)
	for time.Now().Before(deadline) {
	}
	return time.Since(start)
}

// RecordPrecisionSpin accounts separately from actual time.Sleep diagnostics.
func (c *TimingController) RecordPrecisionSpin(elapsed time.Duration) {
	if elapsed < 0 {
		elapsed = 0
	}
	c.mu.Lock()
	c.precisionSpins = saturatedTimingAdd(c.precisionSpins, 1)
	c.precisionSpinNS = saturatedTimingAdd(c.precisionSpinNS, uint64(elapsed))
	c.mu.Unlock()
}

// PrecisionSnapshot is cumulative, including scheduling resets.
func (c *TimingController) PrecisionSnapshot() (batches, elapsedNS uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.precisionSpins, c.precisionSpinNS
}

func saturatedTimingAdd(a, b uint64) uint64 {
	if ^uint64(0)-a < b {
		return ^uint64(0)
	}
	return a + b
}

func (c *TimingController) RecordShortSkip() {
	c.mu.Lock()
	c.skippedShort = saturatedTimingAdd(c.skippedShort, 1)
	c.mu.Unlock()
}

// DetailedSnapshot is cumulative since peer creation, including config resets.
func (c *TimingController) DetailedSnapshot() (batches, requestedUS, actualNS, skipped uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.requestedBatches, c.requestedDelayUS, c.actualSleepNS, c.skippedShort
}

func (c *TimingController) Snapshot() (uint64, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.requestedBatches, c.requestedDelayUS
}

// Reset clears per-run schedule state, but keeps cumulative diagnostic counts.
func (c *TimingController) Reset() {
	c.mu.Lock()
	c.lastAttempt = time.Time{}
	c.epoch++
	c.mu.Unlock()
}
