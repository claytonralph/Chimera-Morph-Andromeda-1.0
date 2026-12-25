// SPDX-License-Identifier: Apache-2.0

// V10.0.11: opt-in read-only fusion over the V10.0.10 live V9.3 ledger.
package chimeramorph

import "errors"

// V1011FusedReadout contains a read-only local assessment. No peer delivery
// claim, policy authority, or transport actuation is implied by the assessment.
// A disabled observer cannot return historical evidence from its old epoch.
type V1011FusedReadout struct {
	Enabled    bool
	Assessment V932Assessment
}

// FusedSnapshot uses the same single V93 snapshot timestamp for expiry and
// fusion. No new receive-path work: it is called only for diagnostic reads.
func (s *V1010RuntimeSensor) FusedSnapshot() (V1011FusedReadout, error) {
	if s == nil {
		return V1011FusedReadout{}, errors.New("nil v1011 sensor")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hub == nil {
		return V1011FusedReadout{}, nil
	}
	snapshot, err := s.hub.Snapshot()
	if err != nil {
		return V1011FusedReadout{Enabled: true}, err
	}
	return V1011FusedReadout{Enabled: true, Assessment: v932AssessSnapshot(snapshot)}, nil
}
