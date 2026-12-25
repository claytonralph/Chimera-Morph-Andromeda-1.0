// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"math"
)

// V1010PreparedChange holds uncommitted observer resources. It never exposes
// the sensor network scope and must be aborted on any failed UAPI request.
type V1010PreparedChange struct {
	sensor     *V1010RuntimeSensor
	epoch      uint64
	wasEnabled bool
	change     bool
	hub        *V93Hub
	genome     *V1130GenomeResearch
	used       bool
}

// PrepareConfigure allocates fallible resources without touching the live epoch.
func (s *V1010RuntimeSensor) PrepareConfigure(enabled bool) (*V1010PreparedChange, error) {
	if s == nil {
		return nil, errors.New("nil v1010 sensor")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &V1010PreparedChange{sensor: s, epoch: s.epoch, wasEnabled: s.hub != nil}
	p.change = p.wasEnabled != enabled
	if !p.change {
		return p, nil
	}
	if s.epoch == math.MaxUint64 {
		return nil, errors.New("v1010 scope epoch exhausted")
	}
	if enabled {
		hub, err := NewV93Hub(V93Scope{Network: s.network, Epoch: s.epoch + 1})
		if err != nil {
			return nil, err
		}
		genome, err := NewV1130GenomeResearch(hub)
		if err != nil {
			return nil, err
		}
		p.hub, p.genome = hub, genome
	}
	return p, nil
}

// Commit is infallible under the device IPC serialization contract. Resource
// allocation and validation are complete; concurrent observations may advance
// sequences, but may not change the configured observer epoch.
func (p *V1010PreparedChange) Commit() {
	if p == nil || p.used {
		return
	}
	s := p.sensor
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.epoch != p.epoch || (s.hub != nil) != p.wasEnabled {
		// Another control plane must not configure this sensor while a SET is
		// pending. Fail closed rather than publish a stale prepared generation.
		p.Abort()
		return
	}
	p.used = true
	if !p.change {
		return
	}
	if s.genome != nil {
		s.genome.Stop()
	}
	s.hub, s.genome = p.hub, p.genome
	p.hub, p.genome = nil, nil
	s.epoch++
	s.sequence, s.socketSequence = 0, 0
}

func (p *V1010PreparedChange) Abort() {
	if p == nil || p.used {
		return
	}
	p.used = true
	if p.genome != nil {
		p.genome.Stop()
	}
	p.genome, p.hub = nil, nil
}
