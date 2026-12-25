// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"time"
)

// PeerRuntimeConfig contains the device-level defaults copied into a newly
// created peer's independent Morph/Genome runtime. It deliberately contains
// no upstream Peer, Device, socket, or cryptographic types.
type PeerRuntimeConfig struct {
	ObserverEnabled          bool
	SurvivalEnabled          bool
	MemoryEnabled            bool
	EvolutionEnabled         bool
	EvolutionIntervalSeconds uint32
	PaddingPolicyV2          uint32
	Now                      time.Time
}

// PeerRuntime owns the complete per-peer Morph/Genome controller set. The
// upstream-compatible device layer stores one value of this Core-owned type
// and supplies only local observations/configuration values.
//
// Do not copy PeerRuntime after Init or after any controller has been used.
type PeerRuntime struct {
	Controller   Controller
	Genome       GenomeController
	Behavior     BehaviorController
	Path         PathController
	SafetyGuard  SafetyGuard
	Timing       TimingController
	GenomeBudget HourlyBudget
	Feedback     Feedback

	V1010 *V1010RuntimeSensor
	V102  *V102LiveSurvival
	V1125 *V1125Journal
	V103  *V103LiveMemory

	initialized bool
}

// Init constructs the per-peer observer components and applies the device
// defaults before the peer is published to packet-processing goroutines.
// Init is intentionally a one-time operation; live changes use the individual
// controller APIs after publication.
func (r *PeerRuntime) Init(cfg PeerRuntimeConfig) error {
	if r == nil {
		return errors.New("nil Morph peer runtime")
	}
	if r.initialized {
		return errors.New("Morph peer runtime already initialized")
	}

	sensor, err := NewV1010RuntimeSensor()
	if err != nil {
		return err
	}
	if err := sensor.Configure(cfg.ObserverEnabled); err != nil {
		return err
	}

	survival, err := NewV102LiveSurvival()
	if err != nil {
		_ = sensor.Configure(false)
		return err
	}
	if err := survival.Configure(cfg.SurvivalEnabled); err != nil {
		_ = sensor.Configure(false)
		return err
	}

	memory, err := NewV103LiveMemory()
	if err != nil {
		_ = survival.Configure(false)
		_ = sensor.Configure(false)
		return err
	}
	if err := memory.Configure(cfg.MemoryEnabled); err != nil {
		_ = memory.Configure(false)
		_ = survival.Configure(false)
		_ = sensor.Configure(false)
		return err
	}

	now := cfg.Now
	if now.IsZero() {
		now = time.Now()
	}
	interval := cfg.EvolutionIntervalSeconds
	if interval == 0 {
		interval = DefaultEvolutionIntervalSeconds
	}

	r.V1010 = sensor
	r.V102 = survival
	r.V103 = memory
	r.V1125 = new(V1125Journal)
	r.Genome.ConfigureEvolution(now, cfg.EvolutionEnabled, interval)
	r.Genome.ConfigurePaddingPolicy(cfg.PaddingPolicyV2)
	r.initialized = true
	return nil
}

// ResetForStart resets only per-run Morph/Genome state, matching the original
// device lifecycle. Spent GenomeBudget, learned PathController limits and
// SafetyGuard evidence intentionally survive a peer Down/Up cycle.
func (r *PeerRuntime) ResetForStart() {
	if r == nil {
		return
	}
	r.Feedback.Reset()
	r.Controller.Reset()
	r.Genome.Reset()
	r.Behavior.Reset()
	r.Timing.Reset()
}

// Initialized reports whether Init completed successfully. It is intended for
// construction-time diagnostics, not as a synchronization primitive.
func (r *PeerRuntime) Initialized() bool {
	return r != nil && r.initialized
}
