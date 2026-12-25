// SPDX-License-Identifier: Apache-2.0

// Package chimeramorph provides experimental transport padding policies.
// The policy changes only padding inside authenticated VPN data packets.
package chimeramorph

import (
	genome "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/genomeengine/genome"
	"sync"
	"time"
)

const (
	MinEpoch = 7 * time.Second
	MaxEpoch = 23 * time.Second
)

// Controller tracks one outbound peer. It uses time.Time's monotonic component
// and externally supplied random samples; no on-wire negotiation is required.
// Inactive peers do not schedule timers or emit traffic. A Controller must not
// be copied after first use.
type Controller struct {
	mu          sync.RWMutex
	initialized bool
	profile     Profile
	epoch       uint64
	next        time.Time
}

// Next returns the current live profile. A transition occurs on the first
// packet after the randomized deadline. This varies by peer, not Unix time.
// The random sample is for traffic variation, never key derivation or crypto.
func (c *Controller) Next(now time.Time, sample uint32) Profile {
	// The overwhelming majority of packets arrive before the epoch deadline.
	// Read-only arrivals share the read lock, while initialization, deadline
	// transitions, and Reset remain serialized with the exclusive lock.
	c.mu.RLock()
	if c.initialized && now.Before(c.next) {
		profile := c.profile
		c.mu.RUnlock()
		return profile
	}
	c.mu.RUnlock()

	c.mu.Lock()
	defer c.mu.Unlock()
	// A concurrent caller may already have advanced the epoch. Recheck under
	// the writer lock to avoid extra transitions and preserve packet ordering.
	if c.initialized && now.Before(c.next) {
		return c.profile
	}
	if !c.initialized {
		c.profile = Profile(sample % 3)
		c.initialized = true
	} else if now.Before(c.next) {
		return c.profile
	} else {
		// Always choose a different profile when an epoch expires.
		c.profile = Profile((int(c.profile) + 1 + int(sample>>16&1)) % 3)
		c.epoch++
	}
	// 7..23 seconds inclusive. No universal repeating 90-second cycle.
	duration := time.Duration(7+(sample>>8)%17) * time.Second
	c.next = now.Add(duration)
	return c.profile
}

// Reset returns the controller to its uninitialized state. It is safe to call
// concurrently with Next, because both methods hold c.mu; a packet already
// using its prior profile may complete. Intended for lifecycle resets, not
// repeated per-packet policy changes.
func (c *Controller) Reset() {
	c.mu.Lock()
	c.initialized = false
	c.profile = ProfileSparse
	c.epoch = 0
	c.next = time.Time{}
	c.mu.Unlock()
}

// SelectLivePadding delegates the bounded optional-padding decision to the
// independent Genome policy module. This preserves the pre-extraction API.
func SelectLivePadding(packetSize, wireLimit, bufferMax, maxExtra int, profile Profile, sample uint32) int {
	return genome.SelectLivePadding(packetSize, wireLimit, bufferMax, maxExtra, profile, sample)
}

// Snapshot is diagnostic only. Inactive controllers report ready=false.
func (c *Controller) Snapshot() (profile Profile, epoch uint64, ready bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.profile, c.epoch, c.initialized
}
