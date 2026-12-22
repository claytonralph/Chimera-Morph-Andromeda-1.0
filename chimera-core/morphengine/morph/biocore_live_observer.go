// SPDX-License-Identifier: Apache-2.0

// V10.0.10: opt-in runtime sensor bridge to the existing V9.3 Nervous System.
// Read-only local evidence. No network payload, control authority, or peer trust claim.
package chimeramorph

import (
	"crypto/rand"
	"errors"
	"math"
	"sync"
)

// V1010RuntimeSensor owns an isolated, ephemeral V9.3 hub. Its scope is random
// and never returned via UAPI; it does not contain a peer key or IP address.
// Each enabled interval is a new epoch, so disabled evidence never resurfaces.
type V1010RuntimeSensor struct {
	mu             sync.Mutex
	network        V75NetworkID
	epoch          uint64
	hub            *V93Hub
	sequence       uint64
	socketSequence uint64               // independent V93Socket source high-water mark
	genome         *V1130GenomeResearch // V11.30: epoch-bound original V95 research chain
}

type V1010RuntimeStats struct {
	Enabled                bool
	Epoch                  uint64 // observation generation, including resets
	Sequence               uint64 // monotonic successful event index within epoch
	AcceptedBatches        uint64 // trusted local receive-batch observations, not network delivery ACKs
	RecentBatches          uint64
	RecentValidatedPackets uint64 // includes authenticated keepalives
}

func NewV1010RuntimeSensor() (*V1010RuntimeSensor, error) {
	s := &V1010RuntimeSensor{epoch: 1}
	if _, err := rand.Read(s.network[:]); err != nil {
		return nil, err
	}
	return s, nil
}

// Configure toggles the local sensor, erasing old evidence on every transition.
// Repeated configuration of the same state is a no-op.
func (s *V1010RuntimeSensor) Configure(enabled bool) error {
	if s == nil {
		return errors.New("nil v1010 sensor")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if (s.hub != nil) == enabled {
		return nil
	}
	if s.epoch == math.MaxUint64 {
		return errors.New("v1010 scope epoch exhausted")
	}
	next := s.epoch + 1
	if enabled {
		hub, err := NewV93Hub(V93Scope{Network: s.network, Epoch: next})
		if err != nil {
			return err
		}
		genome, err := NewV1130GenomeResearch(hub)
		if err != nil {
			return err
		}
		s.hub, s.genome = hub, genome
	} else {
		if s.genome != nil {
			s.genome.Stop()
		}
		s.genome = nil
		s.hub = nil
	}
	s.epoch = next
	s.sequence = 0
	s.socketSequence = 0
	return nil
}

// ObserveValidatedReceiveBatch is called only after decryption and anti-replay
// validation, once per inbound batch. V9.3 receives LOCAL monitor evidence,
// never authenticated-peer provenance or proof of packet delivery elsewhere.
func (s *V1010RuntimeSensor) ObserveValidatedReceiveBatch(count uint64) {
	if s == nil || count == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hub == nil || s.sequence == math.MaxUint64 {
		return
	}
	next := s.sequence + 1
	err := s.hub.ObserveLocal(V93Feedback, V93Input{
		Scope:    V93Scope{Network: s.network, Epoch: s.epoch},
		Sequence: next, Signal: V93LocalHealthSample, Value: count,
	})
	if err == nil {
		s.sequence = next
	}
}

// ObserveVerifiedLocalSend is called only by the in-process, progress-verified
// UDP send path after a real socket result. It records kernel-local submission
// evidence, NOT a remote delivery receipt. Never call from peer packets, UAPI,
// or an unverified custom Bind progress report. Receive and socket-source
// sequences remain independent within the same ephemeral observer epoch.
func (s *V1010RuntimeSensor) ObserveVerifiedLocalSend(accepted bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hub == nil || s.socketSequence == math.MaxUint64 {
		return
	}
	signal := V93SendFailed
	if accepted {
		signal = V93SendAccepted
	}
	next := s.socketSequence + 1
	if err := s.hub.ObserveLocal(V93Socket, V93Input{
		Scope:    V93Scope{Network: s.network, Epoch: s.epoch},
		Sequence: next, Signal: signal,
	}); err == nil {
		s.socketSequence = next
	}
}

// Snapshot is advisory and contains neither identity, raw packets, nor remote
// reachability assertions. It cannot advance a transport policy or send data.
func (s *V1010RuntimeSensor) Snapshot() V1010RuntimeStats {
	if s == nil {
		return V1010RuntimeStats{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hub == nil {
		return V1010RuntimeStats{Epoch: s.epoch}
	}
	out, err := s.hub.Snapshot()
	stats := V1010RuntimeStats{Enabled: true, Epoch: s.epoch, Sequence: s.sequence}
	if err != nil {
		return stats
	}
	// Receive sequence advances exactly once per admitted receive batch.
	// Hub TotalAccepted also includes local socket send observations.
	stats.AcceptedBatches = s.sequence
	for _, event := range out.Observations {
		if event.Sensor == V93Feedback && event.Signal == V93LocalHealthSample && event.Provenance == V93LocalMonitor {
			stats.RecentBatches++
			if math.MaxUint64-stats.RecentValidatedPackets >= event.Value {
				stats.RecentValidatedPackets += event.Value
			} else {
				stats.RecentValidatedPackets = math.MaxUint64
			}
		}
	}
	return stats
}

// GenomeResearchSnapshot evaluates the original V9.5 chain under a single
// observer epoch. It is intended for the off-packet-path V11.29 worker.
// Disable/reenable discards all pending proposals and experimental memory.
func (s *V1010RuntimeSensor) GenomeResearchSnapshot() V1130GenomeReadout {
	if s == nil {
		return V1130GenomeReadout{State: "disabled", Reason: "nil_observer", LiveAuthority: "none"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.genome == nil {
		return V1130GenomeReadout{State: "disabled", Reason: "observer_disabled", LiveAuthority: "none"}
	}
	return s.genome.ReviewLive()
}
