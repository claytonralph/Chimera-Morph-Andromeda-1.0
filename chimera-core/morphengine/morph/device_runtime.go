// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import "sync/atomic"

// DeviceConfig owns device-wide Chimera policy settings shared by peers.
// The device adapter parses UAPI and writes these atomic values; policy
// definitions and state types live in Core.
// Do not copy DeviceConfig or DeviceRuntime after first use.
type DeviceConfig struct {
	Enabled                 atomic.Bool
	Adaptive                atomic.Bool
	Genome                  atomic.Bool
	Behavioral              atomic.Bool
	GenomePolicyV2          atomic.Uint32
	TimingEnabled           atomic.Bool
	TimingJitterUS          atomic.Uint32
	TimingGapUS             atomic.Uint32
	TimingMinSleepUS        atomic.Uint32
	TimingPrecisionSpinUS   atomic.Uint32
	PerfObserve             atomic.Bool
	GenomeEvolution         atomic.Bool
	GenomeEvolutionInterval atomic.Uint32
	GenomeHourlyBudget      atomic.Uint64
	GenomeTokenCapacity     atomic.Uint64
	GenomeTokenRefill       atomic.Uint64
	OuterPathMTU            atomic.Uint32
	PathApprovedOuterMTU    atomic.Uint32
	PathIntelligence        atomic.Bool
	V61Scheduler            atomic.Bool
	V62BulkHeadroom         atomic.Bool
	V64ShapingProfile       atomic.Uint32
	V70LivingPolicy         atomic.Bool
	V72Shadow               atomic.Bool
	V82Reflex               atomic.Bool
	V93LiveObserver         atomic.Bool
	V932LiveFusion          atomic.Bool
	V94LiveCognitive        atomic.Bool
	V102LiveSurvival        atomic.Bool
	V103LiveMemory          atomic.Bool
	V104LiveGenome          atomic.Bool
	V105LiveExperiments     atomic.Bool
	V106LiveRecovery        atomic.Bool
	V107LiveSafety          atomic.Bool
	V108Preflight           atomic.Bool
	V109ConsistencyAudit    atomic.Bool
	V110SnapshotGate        atomic.Bool
	V1125ConfigGeneration   atomic.Uint64
	V111LegacyLock          atomic.Bool
	V6SafetyGuard           atomic.Bool
	MaxPadding              atomic.Uint32
	ProbeGovernorEnabled    atomic.Bool
}

// DeviceRuntime owns device-scoped Chimera runtime state. It is independent of upstream Device,
// peer, socket, TUN, and cryptographic types.
type DeviceRuntime struct {
	Config         DeviceConfig
	ResearchBudget V1134Budget
}
