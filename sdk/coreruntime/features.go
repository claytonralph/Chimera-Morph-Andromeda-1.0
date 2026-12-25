// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.

// Package coreruntime is the backend-neutral composition root of Chimera Core.
//
// It activates the independent engines (Morph, Genome, BioCore research
// stages, Dataplane, Mobility, TransportControl, PeerState, DevicePolicy)
// against the typed contracts in chimera.dev/contracts only. It never imports
// WireGuard, AmneziaWG or any backend adapter: a backend is reached through
// contracts.Backend, contracts.PeerManager and contracts.ObservationSource.
// Any backend that implements those contracts gets the same Chimera features.
package coreruntime

import (
	"errors"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/configengine/profile"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/genomeengine"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/genomeengine/genome"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine"
	morph "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine/morph"
)

// Features is the typed, backend-neutral set of Chimera features to activate.
// It mirrors the neutral profile flags and adds the read-only BioCore research
// chain, which the profile projection previously left unreachable.
type Features struct {
	Morph            bool
	MaxPadding       uint32
	Genome           bool
	Evolution        bool
	EvolutionSeconds uint32
	HourlyBudget     uint64
	PaddingPolicy    uint32
	Timing           bool
	TimingJitterUS   uint32
	TimingGapUS      uint32
	Safety           bool
	Observer         bool
	Survival         bool
	Memory           bool
	Mobility         bool
	TransportControl bool
	// Morph shaping controls (zero values keep the previous behaviour).
	PathIntelligence bool
	BulkHeadroom     bool
	LivingPolicy     bool
	ShapingProfile   uint32
	OuterMTU         uint32
	TimingMinSleepUS uint32
	TimingSpinUS     uint32
	// Research activates the remaining read-only BioCore stages (Shadow,
	// Reflex, Fusion, Cognitive, Genome stage, Experiments, Recovery, Safety
	// stage, Preflight, Consistency audit and Snapshot gate). By their own
	// contracts these stages observe and report only; they never send packets
	// or change policy.
	Research bool
}

// Default values used by Full. They match the existing profile defaults.
const (
	DefaultMaxPadding       = 64
	DefaultHourlyBudget     = 64 << 20
	DefaultTimingJitterUS   = morph.DefaultTimingJitterUS
	DefaultTimingGapUS      = morph.DefaultTimingGapUS
	DefaultEvolutionSeconds = genome.DefaultEvolutionIntervalSeconds
)

// FromProfile projects the neutral typed profile. Research follows the
// observer chain: when Observer, Survival and Memory are all requested the
// downstream read-only research stages are enabled too, so the reported
// activation chain is reachable instead of silently stopping at Survival.
func FromProfile(i profile.InterfaceConfig) Features {
	f := Features{
		Morph: i.ChimeraMorph, MaxPadding: i.ChimeraMaxPadding,
		Genome: i.ChimeraGenome, Evolution: i.ChimeraEvolution, EvolutionSeconds: DefaultEvolutionSeconds,
		HourlyBudget: i.ChimeraHourlyBudget, PaddingPolicy: morph.PolicyBalanced,
		Timing: i.ChimeraTiming, TimingJitterUS: i.TimingJitterUS, TimingGapUS: i.TimingGapUS,
		Safety: i.ChimeraSafety, Observer: i.ChimeraObserver, Survival: i.ChimeraSurvival, Memory: i.ChimeraMemory,
		Mobility: i.ChimeraMobility, TransportControl: i.ChimeraTransportControl,
		PathIntelligence: i.ChimeraPathIntelligence, BulkHeadroom: i.ChimeraBulkHeadroom, LivingPolicy: i.ChimeraLivingPolicy,
		ShapingProfile: i.ChimeraShapingProfile, OuterMTU: i.ChimeraOuterMTU,
		TimingMinSleepUS: i.TimingMinSleepUS, TimingSpinUS: i.TimingPrecisionSpinUS,
	}
	if i.ChimeraEvolutionSeconds != 0 {
		f.EvolutionSeconds = i.ChimeraEvolutionSeconds
	}
	f.Research = f.Observer && f.Survival && f.Memory
	return f
}

// Validate applies the existing typed prerequisites plus the research chain.
func (f Features) Validate() error {
	i := profile.InterfaceConfig{
		ChimeraMorph: f.Morph, ChimeraGenome: f.Genome, ChimeraTiming: f.Timing, ChimeraSafety: f.Safety,
		ChimeraSurvival: f.Survival, ChimeraMemory: f.Memory, ChimeraObserver: f.Observer, ChimeraEvolution: f.Evolution,
		ChimeraPathIntelligence: f.PathIntelligence, ChimeraBulkHeadroom: f.BulkHeadroom, ChimeraLivingPolicy: f.LivingPolicy,
		ChimeraShapingProfile: f.ShapingProfile, ChimeraOuterMTU: f.OuterMTU,
		TimingMinSleepUS: f.TimingMinSleepUS, TimingPrecisionSpinUS: f.TimingSpinUS,
	}
	if err := i.ValidateFeatureDependencies(); err != nil {
		return err
	}
	if f.Research && !(f.Observer && f.Survival && f.Memory) {
		return errors.New("Research requires Observer, Survival and Memory")
	}
	if f.Evolution && (f.EvolutionSeconds == 0) {
		return errors.New("Evolution requires a nonzero interval")
	}
	return nil
}

// genomePeers is the empty visitor used while no peer runtime exists yet; the
// dataplane creates peer runtimes lazily from the published device defaults.
func genomePeers(func(*morph.PeerRuntime)) {}

// DeviceConfig builds the Morph device configuration for f. Genome policies
// are published through genomeengine, which owns their bounds, and the
// research bundle through morphengine, which owns the 14 admission flags.
func (f Features) DeviceConfig() (*morph.DeviceConfig, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	c := &morph.DeviceConfig{}
	c.Enabled.Store(f.Morph)
	c.Adaptive.Store(f.Morph)
	c.MaxPadding.Store(f.MaxPadding)
	c.Genome.Store(f.Genome)
	c.Behavioral.Store(f.Genome)
	c.GenomeHourlyBudget.Store(f.HourlyBudget)
	c.V6SafetyGuard.Store(f.Safety)
	c.TimingEnabled.Store(f.Timing)
	c.V61Scheduler.Store(f.Timing)
	c.TimingJitterUS.Store(f.TimingJitterUS)
	c.TimingGapUS.Store(f.TimingGapUS)
	c.TimingMinSleepUS.Store(f.TimingMinSleepUS)
	c.TimingPrecisionSpinUS.Store(f.TimingSpinUS)
	c.PathIntelligence.Store(f.PathIntelligence)
	c.V62BulkHeadroom.Store(f.BulkHeadroom)
	c.V70LivingPolicy.Store(f.LivingPolicy)
	c.V64ShapingProfile.Store(f.ShapingProfile)
	c.OuterPathMTU.Store(f.OuterMTU)

	visit := genomeengine.VisitPeers[*morph.PeerRuntime](genomePeers)
	genomeengine.ConfigurePaddingPolicy(c, visit, f.PaddingPolicy)
	if f.Genome {
		seconds := f.EvolutionSeconds
		if seconds == 0 {
			seconds = DefaultEvolutionSeconds
		}
		genomeengine.ConfigureEvolution(c, visit, time.Now(), f.Evolution, seconds)
		if f.Evolution && !c.GenomeEvolution.Load() {
			return nil, errors.New("genome evolution interval rejected by Genome engine")
		}
	}

	// Observation chain. Fusion and Cognitive are the read-only correlation
	// stages between the Observer and Survival; without them Survival and
	// everything downstream can never become active (morphengine.Stages).
	c.V93LiveObserver.Store(f.Observer)
	c.V932LiveFusion.Store(f.Observer)
	c.V94LiveCognitive.Store(f.Observer)
	c.V102LiveSurvival.Store(f.Survival)
	c.V103LiveMemory.Store(f.Memory)
	if f.Research {
		morphengine.PublishBundle(c, true)
	}
	return c, nil
}

// Stages reports the activation chain that is actually reachable.
func Stages(c *morph.DeviceConfig) morphengine.ActiveStages { return morphengine.Stages(c) }
