// SPDX-License-Identifier: Apache-2.0

// Package genomeengine owns Genome configuration publication, using only
// narrow callback interfaces. It has no Morph, WireGuard or device dependency.
package genomeengine

import (
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/genomeengine/genome"
)

// Publisher is implemented by the Morph-side device configuration adapter.
// Publication happens after applying each change to current peers.
type Publisher interface {
	PublishGenomeEvolution(enabled bool, seconds uint32)
	PublishGenomePaddingPolicy(mode uint32)
}

// PeerAdapter is implemented by each peer runtime without exposing concrete
// Morph or device types to this module.
type PeerAdapter interface {
	ApplyGenomeEvolution(now time.Time, enabled bool, seconds uint32)
	ApplyGenomePaddingPolicy(mode uint32)
}

// VisitPeers preserves the caller-owned peer-map lock with type inference.
type VisitPeers[P PeerAdapter] func(func(P))

// ConfigureEvolution rejects invalid interval values before visiting peers or
// publishing device defaults. Peers and future peers must observe one policy.
func ConfigureEvolution[P PeerAdapter](c Publisher, visit VisitPeers[P], now time.Time, enabled bool, seconds uint32) {
	if seconds < genome.MinEvolutionIntervalSeconds || seconds > genome.MaxEvolutionIntervalSeconds {
		return
	}
	visit(func(p P) { p.ApplyGenomeEvolution(now, enabled, seconds) })
	c.PublishGenomeEvolution(enabled, seconds)
}

// ConfigurePaddingPolicy rejects unknown modes at the owner boundary,
// preventing disagreement between live peers and future peer defaults.
func ConfigurePaddingPolicy[P PeerAdapter](c Publisher, visit VisitPeers[P], mode uint32) {
	if !genome.ValidPolicyMode(mode) {
		return
	}
	visit(func(p P) { p.ApplyGenomePaddingPolicy(mode) })
	c.PublishGenomePaddingPolicy(mode)
}
