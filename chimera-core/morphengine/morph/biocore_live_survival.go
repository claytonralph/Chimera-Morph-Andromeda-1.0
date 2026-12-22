// SPDX-License-Identifier: Apache-2.0

// V10.2: live-derived, non-actuating bridge to existing V8.9 Survival Trials.
// No remotely authenticated delivery/expiry evidence exists in this adapter.
package chimeramorph

import (
	"crypto/rand"
	"errors"
	"math"
	"sync"
	"time"
)

type V102LiveReadout struct {
	Active    bool
	Epoch     uint64 // incremented on enable/disable transition
	Sequence  uint64 // successful local events within this epoch
	Diagnosis V102Assessment
	Research  V89Snapshot
}

type V102LiveSurvival struct {
	mu              sync.Mutex
	network         V75NetworkID
	epoch, sequence uint64
	lastAt          time.Time
	engine          *V102Engine
	trial           *V89SurvivalTrial
}

func NewV102LiveSurvival() (*V102LiveSurvival, error) {
	s := &V102LiveSurvival{epoch: 1}
	if _, err := rand.Read(s.network[:]); err != nil {
		return nil, err
	}
	return s, nil
}

// Configure invalidates all prior diagnostic events on every enable/disable
// transition. No events survive a disabled observer/fusion/cognitive gate.
func (s *V102LiveSurvival) Configure(active bool) error {
	if s == nil {
		return errors.New("nil v102 sensor")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if (s.engine != nil) == active {
		return nil
	}
	if s.epoch == math.MaxUint64 {
		return ErrV102Epoch
	}
	next := s.epoch + 1
	if active {
		// The V8.9 experiment is retained in its unverified state until an
		// independent trusted receipt adapter has actually been implemented.
		trial, err := NewV89SurvivalTrial(s.network, next)
		if err != nil {
			return err
		}
		s.trial = trial
		s.engine = NewV102Engine(V102Config{MaxPeers: 1})
	} else {
		if s.trial != nil {
			s.trial.Stop()
		}
		s.trial = nil
		s.engine = nil
	}
	s.sequence, s.lastAt, s.epoch = 0, time.Time{}, next
	return nil
}

// ObserveLocal is only for source-authenticated incoming traffic or locally
// reported send outcomes. It cannot accept externally supplied proof events.
// It does not call Record on V89SurvivalTrial because unverified remote
// receipt must NOT become the V89 PeerReceiptVerified flag.
func (s *V102LiveSurvival) ObserveLocal(kind V102Kind) {
	if s == nil {
		return
	}
	if kind != V102AuthenticatedIncoming && kind != V102LocalSendAccepted && kind != V102LocalSendError {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil || s.sequence == math.MaxUint64 {
		return
	}
	now := time.Now()
	if !now.After(s.lastAt) {
		now = s.lastAt.Add(time.Nanosecond)
	}
	seq := s.sequence + 1
	if _, err := s.engine.Observe(V102Event{Peer: "local", Epoch: s.epoch, Sequence: seq, At: now, Kind: kind}); err == nil {
		s.sequence, s.lastAt = seq, now
	}
}

func (s *V102LiveSurvival) Read() V102LiveReadout {
	if s == nil {
		return V102LiveReadout{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return V102LiveReadout{Epoch: s.epoch}
	}
	out := V102LiveReadout{Active: true, Epoch: s.epoch, Sequence: s.sequence, Research: s.trial.Snapshot(),
		Diagnosis: V102Assessment{Classification: V102Insufficient, Authority: "read_only_no_transport_actuation"}}
	if d, ok := s.engine.Read("local", time.Now()); ok {
		d.Peer = "" // no peer labels or identity leaves the per-peer UAPI
		out.Diagnosis = d
	}
	return out
}
