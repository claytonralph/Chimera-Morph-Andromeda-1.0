// SPDX-License-Identifier: Apache-2.0

// V11.31: original research-lifecycle orchestration using V9.5, V9.6, V9.7.
// Offline experiments are real research algorithm calls, not transport writes.
package chimeramorph

import "time"

// V1131OfflineOutcome contains the original experiment and model evaluation.
// Synthetic score differences are never accepted as delivery measurements.
type V1131OfflineOutcome struct {
	Experiment     V97Experiment
	Simulation     V97Simulation
	JournalEntries int
	MemoryRecords  int
	LiveAuthority  string
}

// PlanOffline calls V97.Next, which calls the original V95 Evolver and
// consults verified V96 memory as a comparator hypothesis.
func (r *V1130GenomeResearch) PlanOffline(a V73Authority, class uint8) (V97Experiment, error) {
	if r == nil || r.coordinator == nil {
		return V97Experiment{}, ErrV97Rejected
	}
	return r.coordinator.Next(a, class)
}

// SimulateOffline executes the original V97 bounded score model for an
// existing experiment. No synthetic scores enter trusted contextual memory.
func (r *V1130GenomeResearch) SimulateOffline(experiment V97Experiment, samples []V97SyntheticSample, a V73Authority, now time.Time) (V97Simulation, error) {
	if r == nil || r.coordinator == nil {
		return V97Simulation{}, ErrV97Rejected
	}
	return r.coordinator.Simulate(experiment, samples, a, now)
}

// RunSyntheticOffline runs both original proposal and experimentation stages
// together, using caller-supplied model coefficients, with no packet writes.
func (r *V1130GenomeResearch) RunSyntheticOffline(a V73Authority, class uint8, samples []V97SyntheticSample, now time.Time) (V1131OfflineOutcome, error) {
	if r == nil || r.coordinator == nil {
		return V1131OfflineOutcome{}, ErrV97Rejected
	}
	x, err := r.PlanOffline(a, class)
	if err != nil {
		return V1131OfflineOutcome{}, err
	}
	s, err := r.SimulateOffline(x, samples, a, now)
	if err != nil {
		return V1131OfflineOutcome{}, err
	}
	return V1131OfflineOutcome{
		Experiment: x, Simulation: s,
		JournalEntries: len(r.coordinator.Journal()),
		MemoryRecords:  len(r.memory.Snapshot(now)),
		LiveAuthority:  "none",
	}, nil
}

// AdmitVerifiedOffline is the real original V97 -> V95 -> V94 -> V96 path.
// The caller must independently measure the paired study, and the existing
// V94 authority, provenance, scope and anti-replay checks remain in force.
func (r *V1130GenomeResearch) AdmitVerifiedOffline(id uint64, gate V75SourceGate, a V73Authority, study V94Study, now time.Time) (int, error) {
	if r == nil || r.coordinator == nil {
		return 0, ErrV97Rejected
	}
	return r.coordinator.AdmitVerified(id, gate, a, study, now)
}

// VerifiedMemorySnapshot and ExperimentJournal report detached original
// research state, for diagnostics and repeatable offline measurements.
func (r *V1130GenomeResearch) VerifiedMemorySnapshot(now time.Time) []V96Record {
	if r == nil || r.memory == nil {
		return nil
	}
	return r.memory.Snapshot(now)
}
func (r *V1130GenomeResearch) ExperimentJournal() []V97Simulation {
	if r == nil || r.coordinator == nil {
		return nil
	}
	return r.coordinator.Journal()
}
