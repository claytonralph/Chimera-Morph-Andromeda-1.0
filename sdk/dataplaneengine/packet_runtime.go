// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package dataplaneengine

import (
	"errors"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/mobilityengine"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine"
	morph "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine/morph"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/peerstate"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/transportcontrol"
	"math/rand"
	"sync"
	"sync/atomic"
	"time"
)

// PacketRuntime owns existing per-peer engine orchestration. K is an opaque,
// comparable peer handle; zero is reserved. The adapter owns physical packet
// I/O and supplies only authenticated observations and local submission results.
// A runtime belongs to one device lifetime; do not copy it or reuse it across devices.
type PacketRuntime[K comparable] struct {
	config                                                                         *morph.DeviceConfig
	state                                                                          *peerstate.State
	running                                                                        func() bool
	mobility                                                                       *mobilityengine.AuthenticatedEndpointObserver[K]
	transportEnabled                                                               bool
	paddingMu                                                                      sync.Mutex
	paddingPeers                                                                   map[K]*morph.PeerRuntime
	transportRetries, transportExhausted, transportHandshakes                      atomic.Uint64
	morphPaddedPackets, morphPaddingBytes, morphPaddingDecisions                   atomic.Uint64
	genomeDecisions, localSendBatches, localSendFailures, authenticatedPeerPackets atomic.Uint64
	// research bounds the read-only BioCore research workers (V11.34).
	research morph.V1134Budget
}

// NewPacketRuntime retains the existing device initialization check and feature flags.
func NewPacketRuntime[K comparable](cfg *morph.DeviceConfig, mobility, transport bool, running func() bool) (*PacketRuntime[K], error) {
	if cfg == nil || running == nil {
		return nil, errors.New("packet runtime configuration and owner required")
	}
	peer := &morph.PeerRuntime{}
	if err := peer.Init(morph.PeerRuntimeConfig{Now: time.Now()}); err != nil {
		return nil, err
	}
	return &PacketRuntime[K]{config: cfg, state: &peerstate.State{}, running: running, mobility: mobilityengine.NewAuthenticatedEndpointObserver[K](mobility), transportEnabled: transport, paddingPeers: make(map[K]*morph.PeerRuntime)}, nil
}
func (t *PacketRuntime[K]) ObserveEndpoint(peer K, previous, current string) {
	if t.running() {
		t.mobility.Observe(peer, previous, current)
	}
}
func (t *PacketRuntime[K]) AccountInbound(now time.Time) { AccountInbound(t.state, now) }
func (t *PacketRuntime[K]) PaddingCounters() (decisions, packets, bytes uint64) {
	return t.morphPaddingDecisions.Load(), t.morphPaddedPackets.Load(), t.morphPaddingBytes.Load()
}
func (t *PacketRuntime[K]) PeerCount() int {
	t.paddingMu.Lock()
	defer t.paddingMu.Unlock()
	return len(t.paddingPeers)
}

// Release forgets every peer once the backend has closed. A backend may hang
// cleanup work on objects its peers own; while a peer is still listed here,
// that work never runs and the whole closed session stays in memory.
func (t *PacketRuntime[K]) Release() {
	t.paddingMu.Lock()
	clear(t.paddingPeers)
	t.paddingMu.Unlock()
	t.mobility.Release()
}

// The backend calls this for each actual outgoing non-keepalive packet
// before AEAD sealing. State is separate for each configured peer.
func (t *PacketRuntime[K]) SelectWirePadding(peer K, inner, framed, overhead, mtu, maximum int) int {
	if !t.config.Enabled.Load() || !t.running() || peer == *new(K) {
		return 0
	}
	r := t.PeerRuntime(peer)
	if r == nil {
		return 0
	}
	if t.config.Genome.Load() {
		t.genomeDecisions.Add(1)
	}
	t.morphPaddingDecisions.Add(1)
	extra, _ := r.SelectPadding(t.config, morph.PaddingRequest{
		PacketSize: framed, InnerSize: inner, TunnelMTU: mtu,
		MinMessageSize: overhead, MaxMessageSize: maximum,
	}, rand.Uint32)
	if extra <= 0 || extra > maximum-framed {
		return 0
	}
	t.morphPaddedPackets.Add(1)
	t.morphPaddingBytes.Add(uint64(extra))
	return extra
}

func (t *PacketRuntime[K]) PeerRuntime(peer K) *morph.PeerRuntime {
	if peer == *new(K) || !t.running() {
		return nil
	}
	t.paddingMu.Lock()
	defer t.paddingMu.Unlock()
	if !t.running() {
		return nil
	}
	if r := t.paddingPeers[peer]; r != nil {
		return r
	}
	r := &morph.PeerRuntime{}
	if err := r.Init(morph.PeerRuntimeConfig{Now: time.Now(), ObserverEnabled: t.config.V93LiveObserver.Load(), SurvivalEnabled: t.config.V102LiveSurvival.Load(), MemoryEnabled: t.config.V103LiveMemory.Load(), EvolutionEnabled: t.config.GenomeEvolution.Load(), EvolutionIntervalSeconds: t.config.GenomeEvolutionInterval.Load(), PaddingPolicyV2: t.config.GenomePolicyV2.Load()}); err != nil {
		return nil
	}
	t.paddingPeers[peer] = r
	return r
}

func (t *PacketRuntime[K]) BeforeSend(peer K, batch OutboundBatch, packetCount int) func(error) {
	if !t.running() || (!t.config.Enabled.Load() && !t.config.V93LiveObserver.Load()) {
		return nil
	}
	r := t.PeerRuntime(peer)
	if r == nil {
		return nil
	}
	if packetCount <= 0 || !batch.HasData() {
		return nil
	}
	now := time.Now()
	plan := PlanOutbound(batch, t.config, r, now, now, rand.Uint32)
	plan.ApplyPacing(t.config, r, func() bool { return t.running() }, time.Sleep)
	return func(err error) {
		if !t.running() {
			return
		}
		t.localSendBatches.Add(1)
		if err != nil {
			t.localSendFailures.Add(1)
		}
		// No indexed failing packet is available from this backend callback.
		// Never invent the failed packet size or infer remote delivery.
		plan.ObserveSubmission(t.config, r, t.state, Submission{Submitted: err == nil, Err: err, PacketCount: packetCount}, t.config.V93LiveObserver.Load(), t.bioObserver(r))
	}
}

func (t *PacketRuntime[K]) ObservePeerReceive(peer K, count uint64) {
	if !t.running() || (!t.config.Enabled.Load() && !t.config.V93LiveObserver.Load()) || count == 0 {
		return
	}
	r := t.PeerRuntime(peer)
	if r == nil {
		return
	}
	t.authenticatedPeerPackets.Add(count)
	ObserveAuthenticatedPacket(t.config, r, time.Now())
	// Backend has authenticated, replay-filtered and source-authorized these.
	batch := NewInboundBatch()
	batch.Validated = count
	ReceiveBatch(t.config, r, batch, t.bioObserver(r))
}

// Only trusted Core callbacks supply events; neither remote delivery nor
// successful failover is inferred from local send or incoming traffic.
func (t *PacketRuntime[K]) bioObserver(r *morph.PeerRuntime) func(morph.V102Kind) {
	return func(kind morph.V102Kind) {
		if t.config.V102LiveSurvival.Load() && r.V102 != nil {
			r.V102.ObserveLocal(kind)
		}
		if t.config.V103LiveMemory.Load() && r.V103 != nil {
			r.V103.ObserveLocal(kind)
		}
		// The full read-only research chain (Genome stage, experiments,
		// recovery, safety, consistency audit) runs only when every stage of
		// the research bundle is admitted; workers are bounded by t.research.
		morphengine.ObserveConfig(t.config, &t.research, r, kind, func() bool { return !t.running() })
	}
}

// ResearchSnapshot reports the bounded BioCore research workers. It is local
// evidence only and grants no live authority.
func (t *PacketRuntime[K]) ResearchSnapshot() morph.V1134BudgetReadout { return t.research.Snapshot() }

func (t *PacketRuntime[K]) Evidence() contracts.RuntimeEvidence {
	e := contracts.RuntimeEvidence{MobilityObservationEnabled: t.mobility != nil && t.mobility.Enabled(), BioCoreObservationEnabled: t.config.V93LiveObserver.Load() && (t.config.V102LiveSurvival.Load() || t.config.V103LiveMemory.Load()), GenomeDecisions: t.genomeDecisions.Load(), LocalSendBatches: t.localSendBatches.Load(), LocalSendFailures: t.localSendFailures.Load(), AuthenticatedPeerPackets: t.authenticatedPeerPackets.Load()}
	e.TransportRetries = t.transportRetries.Load()
	e.TransportExhausted = t.transportExhausted.Load()
	e.TransportHandshakes = t.transportHandshakes.Load()
	if t.mobility != nil {
		e.MobilityObservedPeers, e.MobilityEndpointChanges, e.MobilityConfiguredMatches = t.mobility.Snapshot()
	}
	t.paddingMu.Lock()
	defer t.paddingMu.Unlock()
	for _, r := range t.paddingPeers {
		_, _, ready := r.Genome.Snapshot()
		if ready {
			e.GenomeReadyPeers++
		}
		used, _ := r.GenomeBudget.Snapshot()
		e.GenomeBudgetBytes += used
		b, _, _, _ := r.Timing.DetailedSnapshot()
		e.TimingBatches += b
		if r.V1010 != nil {
			e.ObserverBatches += r.V1010.Snapshot().AcceptedBatches
		}
		if r.V102 != nil {
			v := r.V102.Read()
			if v.Active {
				e.SurvivalActivePeers++
				e.SurvivalEvents += v.Sequence
			}
		}
		if r.V103 != nil {
			v := r.V103.Read()
			if v.Active {
				e.MemoryActivePeers++
				e.MemorySamples += uint64(v.Samples)
				e.MemoryLocalErrors += uint64(v.LocalErrors)
				if v.InboundSeen {
					e.MemoryInboundPeers++
				}
			}
		}
	}
	return e
}

// Core decides the existing retransmission boundary; the backend retains
// responsibility for all timers, cryptographic operations and socket I/O.
func (t *PacketRuntime[K]) DecideTransportRetry(peer K, attempts, maximum uint32) bool {
	if !t.transportEnabled || !t.running() || peer == *new(K) {
		return attempts > maximum
	}
	exhausted := transportcontrol.DecideRetransmit(attempts, maximum) == transportcontrol.RetryExhausted
	if exhausted {
		t.transportExhausted.Add(1)
	} else {
		t.transportRetries.Add(1)
		if t.config.Enabled.Load() {
			if r := t.PeerRuntime(peer); r != nil {
				transportcontrol.ObserveRetry(t.config, r, time.Now())
			}
		}
	}
	return exhausted
}

// The backend calls this only after the protocol's verified handshake
// completion, not after a UDP send, an initiation or a TUN read.
func (t *PacketRuntime[K]) ObserveTransportHandshake(peer K) {
	if !t.transportEnabled || !t.running() || peer == *new(K) {
		return
	}
	t.transportHandshakes.Add(1)
	if t.config.Enabled.Load() {
		if r := t.PeerRuntime(peer); r != nil {
			transportcontrol.ObserveSessionEstablished(t.config, r, time.Now())
		}
	}
}
