// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"math"
	"time"
)

type V102PreparedChange struct {
	sensor    *V102LiveSurvival
	epoch     uint64
	wasActive bool
	change    bool
	trial     *V89SurvivalTrial
	engine    *V102Engine
	used      bool
}

func (s *V102LiveSurvival) PrepareConfigure(active bool) (*V102PreparedChange, error) {
	if s == nil {
		return nil, errors.New("nil v102 sensor")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &V102PreparedChange{sensor: s, epoch: s.epoch, wasActive: s.engine != nil}
	p.change = p.wasActive != active
	if !p.change {
		return p, nil
	}
	if s.epoch == math.MaxUint64 {
		return nil, ErrV102Epoch
	}
	if active {
		trial, err := NewV89SurvivalTrial(s.network, s.epoch+1)
		if err != nil {
			return nil, err
		}
		p.trial, p.engine = trial, NewV102Engine(V102Config{MaxPeers: 1})
	}
	return p, nil
}
func (p *V102PreparedChange) Commit() {
	if p == nil || p.used {
		return
	}
	s := p.sensor
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.epoch != p.epoch || (s.engine != nil) != p.wasActive {
		p.Abort()
		return
	}
	p.used = true
	if !p.change {
		return
	}
	if s.trial != nil {
		s.trial.Stop()
	}
	s.trial, s.engine = p.trial, p.engine
	p.trial, p.engine = nil, nil
	s.epoch++
	s.sequence, s.lastAt = 0, time.Time{}
}
func (p *V102PreparedChange) Abort() {
	if p == nil || p.used {
		return
	}
	p.used = true
	if p.trial != nil {
		p.trial.Stop()
	}
	p.trial, p.engine = nil, nil
}
