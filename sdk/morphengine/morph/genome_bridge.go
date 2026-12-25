// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import genome "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/genomeengine/genome"

// Genome is an independent algorithm module. These source-compatible aliases
// keep prior peer-facing Morph APIs intact while eliminating the Morph-owned
// genome implementation. No duplicate evolution, padding or budget code.
type Profile = genome.Profile

const (
	ProfileSparse   = genome.ProfileSparse
	ProfileBalanced = genome.ProfileBalanced
	ProfileWide     = genome.ProfileWide
)

type TrafficState = genome.TrafficState

const (
	TrafficIdleGap     = genome.TrafficIdleGap
	TrafficInteractive = genome.TrafficInteractive
	TrafficBulk        = genome.TrafficBulk
)
const (
	MaxPaddingConfig                = genome.MaxPaddingConfig
	GenomeVersion                   = genome.GenomeVersion
	MinEvolutionIntervalSeconds     = genome.MinEvolutionIntervalSeconds
	MaxEvolutionIntervalSeconds     = genome.MaxEvolutionIntervalSeconds
	DefaultEvolutionIntervalSeconds = genome.DefaultEvolutionIntervalSeconds
	MaxHourlyBudgetBytes            = genome.MaxHourlyBudgetBytes
	MaxTokenCapacityBytes           = genome.MaxTokenCapacityBytes
	MaxTokenRefillBytesPerSecond    = genome.MaxTokenRefillBytesPerSecond
	PolicyVersion2                  = genome.PolicyVersion2
	PolicyLegacy                    = genome.PolicyLegacy
	PolicyBalanced                  = genome.PolicyBalanced
	PolicyEconomical                = genome.PolicyEconomical
)

type Genome = genome.Genome
type GenomeController = genome.GenomeController
type PaddingPolicyV2 = genome.PaddingPolicyV2
type HourlyBudget = genome.HourlyBudget

func SelectGenomePadding(packetSize, wireLimit, bufferMax, operatorCap, genomeCap int, sample uint32) int {
	return genome.SelectGenomePadding(packetSize, wireLimit, bufferMax, operatorCap, genomeCap, sample)
}
func SelectBehavioralPaddingV2(packetSize, wireLimit, bufferMax, operatorCap, genomeCap int, state TrafficState, sample uint32, weights [4]uint8) int {
	return genome.SelectBehavioralPaddingV2(packetSize, wireLimit, bufferMax, operatorCap, genomeCap, state, sample, weights)
}
