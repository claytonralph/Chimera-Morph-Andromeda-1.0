// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"crypto/rand"
	"time"
)

type V103PreparedChange struct {
	sensor    *V103LiveMemory
	wasActive bool
	change    bool
	scope     V75NetworkID
	history   *V96Memory
	memory    *V75Memory
	used      bool
}

func (v *V103LiveMemory) PrepareConfigure(active bool) (*V103PreparedChange, error) {
	if v == nil {
		return nil, ErrV103Memory
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	p := &V103PreparedChange{sensor: v, wasActive: v.active}
	p.change = p.wasActive != active
	if !p.change {
		return p, nil
	}
	if v.revision == ^uint64(0) {
		return nil, ErrV103Memory
	}
	if active {
		if _, err := rand.Read(p.scope[:]); err != nil {
			return nil, err
		}
		history, err := NewV96Memory(p.scope)
		if err != nil {
			return nil, err
		}
		p.history, p.memory = history, NewV75Memory()
	}
	return p, nil
}
func (p *V103PreparedChange) Commit() {
	if p == nil || p.used {
		return
	}
	v := p.sensor
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.active != p.wasActive || v.revision == ^uint64(0) {
		p.Abort()
		return
	}
	p.used = true
	if !p.change {
		return
	}
	if v.historical != nil {
		v.historical.Stop()
	}
	v.historical, v.memory = p.history, p.memory
	p.history, p.memory = nil, nil
	if !p.wasActive {
		v.scope = p.scope
		v.started = time.Now()
	}
	v.revision++
	v.active = !p.wasActive
	v.seq = 0
	v.sampled = [2]bool{}
	v.lastSamples = [2]uint64{}
	v.inboundAt = time.Time{}
}
func (p *V103PreparedChange) Abort() {
	if p == nil || p.used {
		return
	}
	p.used = true
	if p.history != nil {
		p.history.Stop()
	}
	p.history, p.memory = nil, nil
}
