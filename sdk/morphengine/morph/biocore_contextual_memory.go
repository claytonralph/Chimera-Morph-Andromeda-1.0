// SPDX-License-Identifier: Apache-2.0

// V9.6 Contextual Memory. Offline, advisory-only continuity across sessions.
// It cannot create policy authority, restore pending trials, or send packets.
package chimeramorph

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/winsecret"
)

const (
	V96MaxRecords       = 128
	V96MaxReplayKeys    = 512
	V96MaxSnapshotBytes = 262144
	V96Retention        = 7 * 24 * time.Hour
)

var ErrV96Invalid = errors.New("v9.6 invalid, expired, or unauthenticated research memory")

type V96Record struct {
	Epoch      uint64     `json:"epoch"`
	ProposalID uint64     `json:"proposal_id"`
	At         time.Time  `json:"at"`
	Context    V94Context `json:"context"`
	Class      uint8      `json:"class"`
	Genome     V95Genome  `json:"genome"`
	Advantage  int32      `json:"advantage"`
}

type v96ReplayKey struct {
	Epoch uint64    `json:"epoch"`
	ID    uint64    `json:"id"`
	At    time.Time `json:"at"`
}

type V96Memory struct {
	mu      sync.Mutex
	network V75NetworkID
	rows    []V96Record
	replay  []v96ReplayKey
	stopped bool
}

type V96Advice struct {
	Genome        V95Genome
	Samples       int
	WeightedMean  int32
	Reason        string
	LiveAuthority string
}

type v96Payload struct {
	Version uint8          `json:"version"`
	Network V75NetworkID   `json:"network"`
	Records []V96Record    `json:"records"`
	Replay  []v96ReplayKey `json:"replay"`
}

type v96Envelope struct {
	Payload json.RawMessage `json:"payload"`
	MAC     []byte          `json:"mac"`
}

func NewV96Memory(network V75NetworkID) (*V96Memory, error) {
	if network == (V75NetworkID{}) {
		return nil, ErrV96Invalid
	}
	return &V96Memory{network: network}, nil
}

func v96Recent(at, now time.Time) bool {
	return !at.IsZero() && !now.IsZero() && !at.After(now) && now.Sub(at) < V96Retention
}

func v96ValidFields(r V96Record) bool {
	return r.Epoch != 0 && r.ProposalID != 0 && !r.At.IsZero() &&
		(r.Context == V94LocalReporting || r.Context == V94DualReporting) &&
		r.Class >= 1 && r.Class <= 3 && r.Genome.Valid() &&
		r.Advantage >= -1000 && r.Advantage <= 1000
}

func v96Valid(r V96Record, now time.Time) bool {
	return v96ValidFields(r) && v96Recent(r.At, now)
}

func (m *V96Memory) prune(now time.Time) {
	rows := m.rows[:0]
	for _, r := range m.rows {
		if v96Recent(r.At, now) {
			rows = append(rows, r)
		}
	}
	m.rows = rows
	seen := m.replay[:0]
	for _, k := range m.replay {
		if v96Recent(k.At, now) {
			seen = append(seen, k)
		}
	}
	m.replay = seen
}

// Capture imports ONLY previously accepted V9.5 local study outcomes from the
// same opaque network. Pending proposals never enter persistent memory.
func (m *V96Memory) Capture(e *V95Evolver, now time.Time) (int, error) {
	if m == nil || e == nil || !v96Recent(now, now) {
		return 0, ErrV96Invalid
	}
	history := e.History()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped || e.scope.Network != m.network {
		return 0, ErrV96Invalid
	}
	m.prune(now)
	added := 0
	for _, result := range history {
		p := result.Proposal
		r := V96Record{Epoch: p.Scope.Epoch, ProposalID: p.ID, At: result.ObservedAt,
			Context: p.Context, Class: p.TrafficClass, Genome: p.Genome, Advantage: result.Advantage}
		if p.Scope.Network != m.network || p.LiveAuthority != "none" || !v96Valid(r, now) {
			continue
		}
		dup := false
		for _, key := range m.replay {
			if key.Epoch == r.Epoch && key.ID == r.ProposalID {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		if len(m.replay) >= V96MaxReplayKeys {
			break
		} // fail closed, no replay-budget reset
		m.replay = append(m.replay, v96ReplayKey{Epoch: r.Epoch, ID: r.ProposalID, At: r.At})
		if len(m.rows) == V96MaxRecords {
			m.rows = m.rows[1:]
		}
		m.rows = append(m.rows, r)
		added++
	}
	return added, nil
}

// Suggest is research advice only. Historical data cannot authorize admission,
// increase experimental limits, or substitute for fresh V9.3/V9.4 evidence.
func (m *V96Memory) Suggest(ctx V94Context, class uint8, profile ShapingProfile, now time.Time) (V96Advice, error) {
	if m == nil || !v94CandidateOK(profile) || class < 1 || class > 3 ||
		(ctx != V94LocalReporting && ctx != V94DualReporting) || now.IsZero() {
		return V96Advice{}, ErrV96Invalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return V96Advice{}, ErrV96Invalid
	}
	m.prune(now)
	type stat struct {
		genome   V95Genome
		n        int
		weighted int64
		weight   int64
		positive int
	}
	var stats []stat
	for _, r := range m.rows {
		if r.Context != ctx || r.Class != class || r.Genome.Profile != profile {
			continue
		}
		index := -1
		for i := range stats {
			if stats[i].genome == r.Genome {
				index = i
				break
			}
		}
		if index < 0 {
			stats = append(stats, stat{genome: r.Genome})
			index = len(stats) - 1
		}
		weight := int64(1000 / (1 + int(now.Sub(r.At)/(24*time.Hour))))
		stats[index].n++
		if r.Advantage > 0 {
			stats[index].positive++
		}
		stats[index].weight += weight
		stats[index].weighted += int64(r.Advantage) * weight
	}
	result := V96Advice{Reason: "insufficient replicated context-matched experience", LiveAuthority: "none"}
	var best int64
	for _, s := range stats {
		if s.n < 2 || s.positive < 2 || s.weight == 0 {
			continue
		}
		mean := s.weighted / s.weight
		if mean > best {
			best = mean
			result.Genome = s.genome
			result.Samples = s.n
			result.WeightedMean = int32(mean)
			result.Reason = "historical research candidate; fresh verification required"
		}
	}
	return result, nil
}

func (m *V96Memory) Snapshot(now time.Time) []V96Record {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return nil
	}
	m.prune(now)
	return append([]V96Record(nil), m.rows...)
}

// Encode authenticates a versioned snapshot with an external 32+-byte key. The
// key is never stored. The hash authenticates memory files, not study accuracy.
func (m *V96Memory) Encode(key []byte, now time.Time) ([]byte, error) {
	if m == nil || len(key) < 32 || now.IsZero() {
		return nil, ErrV96Invalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return nil, ErrV96Invalid
	}
	m.prune(now)
	body, err := json.Marshal(v96Payload{Version: 1, Network: m.network, Records: m.rows, Replay: m.replay})
	if err != nil {
		return nil, ErrV96Invalid
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(body)
	encoded, err := json.Marshal(v96Envelope{Payload: body, MAC: mac.Sum(nil)})
	if err != nil || len(encoded) > V96MaxSnapshotBytes {
		return nil, ErrV96Invalid
	}
	return encoded, nil
}

// Save writes a private file atomically in an operator-controlled directory.
// It is NOT safe to place snapshots in an attacker-writable directory.
func (m *V96Memory) Save(path string, key []byte, now time.Time) error {
	encoded, err := m.Encode(key, now)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".chimera-memory-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err = tmp.Chmod(0600); err == nil {
		err = v96PrivateFile(tmp)
	}
	if err == nil {
		_, err = tmp.Write(encoded)
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if d, e := os.Open(dir); e == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// v96PrivateFile validates the opened handle, not only path metadata.
func v96PrivateFile(f *os.File) error {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > V96MaxSnapshotBytes {
		return ErrV96Invalid
	}
	if runtime.GOOS == "windows" {
		if err := winsecret.VerifyOpenedFile(f); err != nil {
			return ErrV96Invalid
		}
	} else if info.Mode().Perm()&0077 != 0 {
		return ErrV96Invalid
	}
	return nil
}

func (m *V96Memory) Stop() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopped = true
	m.rows = nil
	m.replay = nil
}
