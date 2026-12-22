// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import "time"

func (c *DeviceConfig) PublishGenomeEvolution(enabled bool, seconds uint32) {
	c.GenomeEvolutionInterval.Store(seconds)
	c.GenomeEvolution.Store(enabled)
}
func (c *DeviceConfig) PublishGenomePaddingPolicy(mode uint32) { c.GenomePolicyV2.Store(mode) }
func (p *PeerRuntime) ApplyGenomeEvolution(now time.Time, enabled bool, seconds uint32) {
	p.Genome.ConfigureEvolution(now, enabled, seconds)
}
func (p *PeerRuntime) ApplyGenomePaddingPolicy(mode uint32) { p.Genome.ConfigurePaddingPolicy(mode) }
