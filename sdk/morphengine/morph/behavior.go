// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"time"
)

const (
	trafficIdleGap       = 5 * time.Second
	trafficWindow        = 2 * time.Second
	trafficSlice         = 250 * time.Millisecond
	trafficSlots         = int(trafficWindow / trafficSlice)
	trafficBulkThreshold = 16
	trafficLargePacket   = 900 // original inner IP size, excluding all padding and framing
	// Brief pauses and near-threshold windows must not cause state flapping.
	trafficBulkHold = 3500 * time.Millisecond
)

type trafficBin struct {
	epoch int64
	count uint16
	large uint16
	valid bool
}

// BehaviorController maintains eight bounded 250ms buckets, providing a
// sliding two-second observation window without per-packet allocations.
// Classification uses separate entry and exit thresholds plus a short hold.
// These heuristics are experimental, not a classifier for websites or apps.
type BehaviorController struct {
	mu               sync.Mutex
	initialized      bool
	last             time.Time
	count            uint16 // diagnostic rolling count, saturating
	large            uint16 // diagnostic rolling large-packet count
	bins             [trafficSlots]trafficBin
	lastBulkEvidence time.Time
	state            TrafficState
	transitions      uint64
}

// Observe classifies outgoing traffic before Chimera adds optional padding.
// Observations arriving slightly out of order from parallel encryption workers
// are counted at the most recently accepted time. Older timestamps remain
// ignored so they cannot revive stale traffic windows. An idle gap is
// reported for its first packet.
func (c *BehaviorController) Observe(now time.Time, packetSize int) TrafficState {
	c.mu.Lock()
	defer c.mu.Unlock()
	if packetSize < 0 {
		return c.state
	}
	if !c.initialized {
		c.initialized = true
		c.last = now
		c.state = TrafficInteractive
	} else {
		if now.Before(c.last) {
			// Encryption workers sample their clocks before acquiring mu.
			// Bounded reordering is normal at high packet rates, and
			// dropping these samples biases the traffic classifier.
			// Treat them as arriving now within one 250ms bucket.
			if c.last.Sub(now) > trafficSlice {
				return c.state
			}
			now = c.last
		}
		if now.Sub(c.last) >= trafficIdleGap {
			c.changeState(TrafficIdleGap)
			c.last = now
			c.count, c.large = 0, 0
			c.bins = [trafficSlots]trafficBin{}
			c.lastBulkEvidence = time.Time{}
			return c.state
		}
		c.last = now
		if c.state == TrafficIdleGap {
			c.changeState(TrafficInteractive)
		}
	}
	// Use fixed-sized buckets. Their epoch values protect against stale
	// samples being counted when slots are reused after a long pause.
	epoch := now.UnixNano() / int64(trafficSlice)
	i := int((epoch%int64(trafficSlots) + int64(trafficSlots)) % int64(trafficSlots))
	bin := &c.bins[i]
	if !bin.valid || bin.epoch != epoch {
		*bin = trafficBin{epoch: epoch, valid: true}
	}
	if bin.count < 65535 {
		bin.count++
	}
	if packetSize >= trafficLargePacket && bin.large < 65535 {
		bin.large++
	}
	var n, big uint32
	for j := range c.bins {
		b := &c.bins[j]
		if b.valid && b.epoch <= epoch && epoch-b.epoch < int64(trafficSlots) {
			n += uint32(b.count)
			big += uint32(b.large)
		}
	}
	if n > 65535 {
		c.count = 65535
	} else {
		c.count = uint16(n)
	}
	if big > 65535 {
		c.large = 65535
	} else {
		c.large = uint16(big)
	}
	if n >= trafficBulkThreshold && big >= 12 {
		c.lastBulkEvidence = now
		c.changeState(TrafficBulk)
	} else if c.state == TrafficBulk && !c.lastBulkEvidence.IsZero() &&
		now.Sub(c.lastBulkEvidence) >= trafficBulkHold && (n < 10 || big < 6) {
		c.changeState(TrafficInteractive)
	}
	return c.state
}

func (c *BehaviorController) changeState(to TrafficState) {
	if c.state != to {
		c.state = to
		c.transitions++
	}
}

// Snapshot returns only high-level state and a transition counter.
func (c *BehaviorController) Snapshot() (TrafficState, uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state, c.transitions, c.initialized
}

// Reset does not reset the independent Genome or its byte-accounting budget.
func (c *BehaviorController) Reset() {
	c.mu.Lock()
	c.initialized = false
	c.last = time.Time{}
	c.count, c.large = 0, 0
	c.bins = [trafficSlots]trafficBin{}
	c.lastBulkEvidence = time.Time{}
	c.state, c.transitions = TrafficInteractive, 0
	c.mu.Unlock()
}

// SelectBehavioralPadding is an experimental weighted range sampler rather
// than the uniform sampler used by Genome V0. Weights are *not* calibrated to
// real HTTPS, QUIC or video traces, and no detection improvement is claimed.
// The result is an optional byte count; full-size packets and invalid inputs
// receive no extra bytes. Callers supply independent random samples.
func SelectBehavioralPadding(packetSize, wireLimit, bufferMax, operatorCap, genomeCap int, state TrafficState, sample uint32) int {
	if packetSize < 0 || wireLimit <= 0 || bufferMax <= 0 || operatorCap <= 0 || genomeCap <= 0 {
		return 0
	}
	if operatorCap > MaxPaddingConfig {
		operatorCap = MaxPaddingConfig
	}
	limit := wireLimit - packetSize
	if available := bufferMax - packetSize; available < limit {
		limit = available
	}
	if genomeCap < limit {
		limit = genomeCap
	}
	if operatorCap < limit {
		limit = operatorCap
	}
	if limit <= 0 {
		return 0
	}
	// Each activity state retains a zero-padding probability, but otherwise
	// samples within overlapping bounded ranges instead of four fixed sizes.
	// The weights are uncalibrated research defaults, not a claim of mimicry.
	r := sample % 100
	var bucket int
	switch state {
	case TrafficIdleGap:
		switch {
		case r < 70:
			bucket = 0
		case r < 85:
			bucket = 1
		case r < 97:
			bucket = 2
		default:
			bucket = 3
		}
	case TrafficInteractive:
		switch {
		case r < 20:
			bucket = 0
		case r < 50:
			bucket = 1
		case r < 85:
			bucket = 2
		default:
			bucket = 3
		}
	case TrafficBulk:
		switch {
		case r < 70:
			bucket = 0
		case r < 90:
			bucket = 1
		case r < 97:
			bucket = 2
		default:
			bucket = 3
		}
	default:
		return 0
	}
	if bucket == 0 {
		return 0
	}
	// The input sample is 32 bits. Mix it separately from the bucket draw
	// so consecutive samples do not map to only a few discrete lengths.
	x := sample ^ (sample >> 16)
	x *= 0x7feb352d
	x ^= x >> 15
	x *= 0x846ca68b
	x ^= x >> 16
	lo, hi := 1, limit
	switch bucket {
	case 1:
		hi = maxInt(1, limit/3)
	case 2:
		lo = maxInt(1, limit/4)
		hi = maxInt(lo, (2*limit)/3)
	case 3:
		lo = maxInt(1, limit/2)
	}
	if lo > limit {
		lo = limit
	}
	if hi > limit {
		hi = limit
	}
	if hi < lo {
		hi = lo
	}
	return lo + int(x%uint32(hi-lo+1))
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
