// SPDX-License-Identifier: Apache-2.0

// Package chimeramorph implements an experimental sender-only, per-peer-run Genome V0.
// The genome changes the size of optional authenticated transport padding only.
// It neither derives from nor modifies any WireGuard handshake or cipher key.
package genome

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"time"
)

const GenomeVersion uint8 = 1

const (
	// Evolution is an optional, sender-only policy refresh. Shorter values
	// would turn the controller into an unnecessary per-packet churn source.
	MinEvolutionIntervalSeconds     uint32 = 60
	MaxEvolutionIntervalSeconds     uint32 = 86400
	DefaultEvolutionIntervalSeconds uint32 = 3600
	maxCapDriftPerTransition               = 8
)

// Genome is a bounded, immutable per-peer-run padding policy. No receiver-side
// negotiation is required because authenticated padding is already supported.
// The three slots represent distinct caps, not network/application identities.
type Genome struct {
	Version uint8
	Caps    [3]int
}

func genomePRF(seed [32]byte, context string, epoch uint64) [32]byte {
	m := hmac.New(sha256.New, seed[:])
	m.Write([]byte("chimera-genome-v0/"))
	m.Write([]byte(context))
	var counter [8]byte
	binary.LittleEndian.PutUint64(counter[:], epoch)
	m.Write(counter[:])
	var result [32]byte
	copy(result[:], m.Sum(nil))
	return result
}

// DeriveGenome is deterministic for reproducible offline tests. The seed must
// come from an independent CSPRNG, not from WireGuard session secrets.
func DeriveGenome(seed [32]byte) Genome {
	return deriveGenomeGeneration(seed, 0)
}

func deriveGenomeGeneration(seed [32]byte, generation uint64) Genome {
	data := genomePRF(seed, "caps", generation)
	return Genome{Version: GenomeVersion, Caps: [3]int{
		8 + int(data[0]%9),
		17 + int(data[1]%32),
		49 + int(binary.LittleEndian.Uint16(data[2:4])%208),
	}}
}

// GenomeController owns one outbound peer RUN's short-lived sender-only policy.
// Routine WireGuard rekeys deliberately do NOT reset or reseed the genome.
// The first decision seeds it with crypto/rand. A CSPRNG failure disables
// optional Genome padding instead of interrupting normal VPN traffic.
// Do not copy after first use.
type GenomeController struct {
	mu          sync.Mutex
	initialized bool
	seed        [32]byte
	policy      Genome
	profile     Profile
	epoch       uint64
	next        time.Time
	last        time.Time
	// These settings survive Reset so peer restarts inherit the device policy.
	evolutionEnabled  bool
	evolutionInterval time.Duration
	evolutionDue      time.Time
	generation        uint64
	driftSteps        uint64
	target            Genome
	policyV2Mode      uint32
	policyV2          PaddingPolicyV2
	policyV2Target    PaddingPolicyV2
}

func (c *GenomeController) initialize(now time.Time, seed [32]byte) {
	c.seed = seed
	c.policy = DeriveGenome(seed)
	c.target = c.policy
	if c.policyV2Mode != PolicyLegacy {
		c.policyV2 = derivePaddingPolicyV2(seed, 0, c.policyV2Mode)
		c.policyV2Target = c.policyV2
	}
	c.initialized = true
	c.last = now
	c.generation = 0
	c.driftSteps = 0
	if c.evolutionEnabled {
		c.evolutionDue = now.Add(c.configuredInterval())
	} else {
		c.evolutionDue = time.Time{}
	}
	c.epoch = 0
	data := genomePRF(c.seed, "epoch", 0)
	c.profile = Profile(data[0] % 3)
	c.next = now.Add(time.Duration(7+int(data[1])%17) * time.Second)
}

// configuredInterval never returns zero for an enabled evolution controller.
func (c *GenomeController) configuredInterval() time.Duration {
	if c.evolutionInterval <= 0 {
		return time.Duration(DefaultEvolutionIntervalSeconds) * time.Second
	}
	return c.evolutionInterval
}

// ConfigureEvolution changes an optional local-only policy without reseeding,
// resetting WireGuard, or refunding any padding allowance. Config changes begin
// a fresh interval at the control-plane event; old cap targets are retained on
// interval edits, and disabled policies freeze their current cap values.
// A zero/invalid interval is rejected without modifying the controller.
func (c *GenomeController) ConfigureEvolution(now time.Time, enabled bool, intervalSeconds uint32) bool {
	if intervalSeconds < MinEvolutionIntervalSeconds || intervalSeconds > MaxEvolutionIntervalSeconds {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	interval := time.Duration(intervalSeconds) * time.Second
	changed := c.evolutionEnabled != enabled || c.evolutionInterval != interval
	if !changed {
		return true
	}
	c.evolutionEnabled = enabled
	c.evolutionInterval = interval
	if !enabled {
		c.evolutionDue = time.Time{}
		c.target = c.policy
		if c.policyV2Mode != PolicyLegacy {
			c.policyV2Target = c.policyV2
		}
	} else if c.initialized {
		// Ignore stale control-clock readings, which must not put deadlines
		// before an already accepted packet observation.
		if now.Before(c.last) {
			now = c.last
		}
		c.evolutionDue = now.Add(interval)
	}
	return true
}

// advanceCap moves a single slot toward its next target without crossing it.
// This bounds any one profile transition to eight optional padding bytes per
// slot even if a newly derived target differs substantially.
func advanceCap(current, target int) int {
	if current < target {
		if target-current <= maxCapDriftPerTransition {
			return target
		}
		return current + maxCapDriftPerTransition
	}
	if current > target {
		if current-target <= maxCapDriftPerTransition {
			return target
		}
		return current - maxCapDriftPerTransition
	}
	return current
}

// Next returns the current sender-only padding cap. Ordinary profile changes
// happen after their deadline; a separate, slower evolution epoch selects the
// next target Genome. The caps drift toward that target at bounded profile
// transitions. A wall-clock jump cannot cause unbounded catch-up iterations.
// The encryption and authenticated framing remain unchanged.
func (c *GenomeController) Next(now time.Time) (Profile, int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.initialized {
		var seed [32]byte
		if _, err := rand.Read(seed[:]); err != nil {
			return ProfileSparse, 0, false
		}
		c.initialize(now, seed)
	} else {
		if now.Before(c.last) {
			return c.profile, c.policy.Caps[c.profile], true
		}
		c.last = now
		if c.evolutionEnabled && !c.evolutionDue.IsZero() && !now.Before(c.evolutionDue) {
			if c.generation < ^uint64(0) {
				c.generation++
				c.target = deriveGenomeGeneration(c.seed, c.generation)
				if c.policyV2Mode != PolicyLegacy {
					c.policyV2Target = derivePaddingPolicyV2(c.seed, c.generation, c.policyV2Mode)
				}
			}
			// Schedule from observed time rather than trying to catch up an
			// arbitrary number of missed epochs on a suspended peer.
			c.evolutionDue = now.Add(c.configuredInterval())
		}
		if !now.Before(c.next) {
			c.epoch++
			data := genomePRF(c.seed, "epoch", c.epoch)
			c.profile = Profile((int(c.profile) + 1 + int(data[0]&1)) % 3)
			c.next = now.Add(time.Duration(7+int(data[1])%17) * time.Second)
			if c.evolutionEnabled && c.generation > 0 && c.policy != c.target {
				for i := range c.policy.Caps {
					c.policy.Caps[i] = advanceCap(c.policy.Caps[i], c.target.Caps[i])
				}
				c.driftSteps++
			}
			if c.evolutionEnabled && c.generation > 0 && c.policyV2Mode != PolicyLegacy {
				c.policyV2 = advancePolicyWeights(c.policyV2, c.policyV2Target)
			}
		}
	}
	return c.profile, c.policy.Caps[c.profile], true
}

// Reset clears the old genome when a peer restarts or the mode changes.
// NEVER reset solely because WireGuard performed a routine cryptographic rekey. A
// concurrent in-flight packet may still use its previously returned cap.
func (c *GenomeController) Reset() {
	c.mu.Lock()
	c.initialized = false
	c.seed = [32]byte{}
	c.policy = Genome{}
	c.profile = ProfileSparse
	c.epoch = 0
	c.next = time.Time{}
	c.last = time.Time{}
	c.target = Genome{}
	c.policyV2 = PaddingPolicyV2{}
	c.policyV2Target = PaddingPolicyV2{}
	c.evolutionDue = time.Time{}
	c.generation = 0
	c.driftSteps = 0
	c.mu.Unlock()
}

// SelectGenomePadding composes the genome cap with the operator-configured
// cap and existing frame/buffer constraints. Caller accounts for upstream
// padding, encapsulation, and authentication overhead in packetSize.
func SelectGenomePadding(packetSize, wireLimit, bufferMax, operatorCap, genomeCap int, sample uint32) int {
	if genomeCap <= 0 || operatorCap <= 0 {
		return 0
	}
	if genomeCap < operatorCap {
		operatorCap = genomeCap
	}
	return SelectLivePadding(packetSize, wireLimit, bufferMax, operatorCap, ProfileWide, sample)
}

// Snapshot exposes non-secret policy state. Seed and PRF material never leave
// the controller. A rekey does not change the epoch.
func (c *GenomeController) Snapshot() (profile Profile, epoch uint64, ready bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.profile, c.epoch, c.initialized
}

// ConfigurePaddingPolicy changes only the optional sender distribution. It
// retains the CSPRNG seed, generation and budgets; no rekey is necessary.
func (c *GenomeController) ConfigurePaddingPolicy(mode uint32) bool {
	if !ValidPolicyMode(mode) {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.policyV2Mode == mode {
		return true
	}
	c.policyV2Mode = mode
	if mode == PolicyLegacy || !c.initialized {
		c.policyV2, c.policyV2Target = PaddingPolicyV2{}, PaddingPolicyV2{}
	} else {
		c.policyV2 = derivePaddingPolicyV2(c.seed, c.generation, mode)
		c.policyV2Target = c.policyV2
	}
	return true
}

// PaddingPolicyWeights returns a copy of the current weights for the requested
// outbound activity state; this never exports the secret Genome seed.
func (c *GenomeController) PaddingPolicyWeights(state TrafficState) [4]uint8 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.initialized || c.policyV2Mode == PolicyLegacy || state > TrafficBulk {
		return [4]uint8{}
	}
	return c.policyV2.Weights[state]
}
