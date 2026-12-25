// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"sync"
	"testing"
)

func v75ID(n byte) V75NetworkID { var v V75NetworkID; v[0] = n; return v }
func v75EID(n uint64) V75EventID {
	var id V75EventID
	for i := uint(0); i < 8; i++ {
		id[i] = byte(n >> (i * 8))
	}
	return id
}
func v75Gate() V75SourceGate { return V75SourceGate{true, true, true} }
func v75Entry(scope byte, event uint64, at uint64, signal V75Signal, good bool) V75Observation {
	return V75Observation{v75ID(scope), v75EID(event), ShapingBalanced, signal, good, at}
}
func TestV75BasicSummaryAndExpiry(t *testing.T) {
	m := NewV75Memory()
	g := v75Gate()
	for i := uint64(1); i <= 6; i++ {
		sig := V75LocalSendSuccess
		if i%2 == 0 {
			sig = V75LocalPathCheck
		}
		if err := m.Record(g, v75Entry(1, i, 100+i, sig, i%2 == 1), 100+i); err != nil {
			t.Fatal(err)
		}
	}
	s, err := m.Snapshot(v75ID(1), 106)
	if err != nil || !s.Known || s.Events != 6 || s.DifferentSignals != 2 || s.EvidenceQuality != V75Corroborated ||
		s.ByProfile[ShapingBalanced].Successes != 3 || s.ByProfile[ShapingBalanced].Failures != 3 {
		t.Fatalf("bad summary %+v %v", s, err)
	}
	expired, err := m.Snapshot(v75ID(1), 3706)
	if err != nil || expired.Known || expired.Events != 0 || expired.EvidenceQuality != V75Insufficient {
		t.Fatalf("not expired %+v %v", expired, err)
	}
	if err = m.Record(g, v75Entry(2, 10, 3706, V75LocalSendError, false), 3706); err != nil {
		t.Fatal(err)
	}
	if len(m.scopes) != 1 {
		t.Fatalf("pruning failed %d", len(m.scopes))
	}
}
func TestV75ReplayAndTampering(t *testing.T) {
	m := NewV75Memory()
	g := v75Gate()
	e := v75Entry(1, 1, 100, V75LocalSendSuccess, true)
	for _, tc := range []struct {
		name  string
		event V75Observation
		gate  V75SourceGate
		now   uint64
	}{
		{"empty scope", func() V75Observation { x := e; x.Network = V75NetworkID{}; return x }(), g, 100},
		{"empty event", func() V75Observation { x := e; x.Event = V75EventID{}; return x }(), g, 100},
		{"bad profile", func() V75Observation { x := e; x.Profile = ShapingProfile(250); return x }(), g, 100},
		{"diversity not admitted", func() V75Observation { x := e; x.Profile = ShapingDiversity; return x }(), g, 100},
		{"unknown signal", func() V75Observation { x := e; x.Signal = 255; return x }(), g, 100},
		{"operator off", e, V75SourceGate{false, true, true}, 100},
		{"untrusted local", e, V75SourceGate{true, false, true}, 100},
		{"future timestamp", func() V75Observation { x := e; x.ObservedSec = 101; return x }(), g, 100},
		{"stale timestamp", e, g, 111},
		{"unauthenticated peer", func() V75Observation { x := e; x.Signal = V75AuthenticatedPeerAck; return x }(), V75SourceGate{true, true, false}, 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := m.Record(tc.gate, tc.event, tc.now); !errors.Is(err, ErrV75Rejected) {
				t.Fatalf("accepted %s: %v", tc.name, err)
			}
		})
	}
	if err := m.Record(g, e, 100); err != nil {
		t.Fatal(err)
	}
	if err := m.Record(g, e, 100); !errors.Is(err, ErrV75Rejected) {
		t.Fatalf("duplicate admitted %v", err)
	}
	if err := m.Record(g, v75Entry(1, 2, 99, V75LocalSendError, false), 100); !errors.Is(err, ErrV75Rejected) {
		t.Fatalf("out of order admitted: %v", err)
	}
	if err := m.Record(g, v75Entry(1, 3, 98, V75LocalSendError, false), 98); !errors.Is(err, ErrV75ClockRegression) {
		t.Fatalf("backwards write: %v", err)
	}
	if _, err := m.Snapshot(v75ID(1), 99); !errors.Is(err, ErrV75ClockRegression) {
		t.Fatalf("backwards read: %v", err)
	}
}
func TestV75BoundedCapacityAndZeroValue(t *testing.T) {
	m := NewV75Memory()
	g := v75Gate()
	for scope := byte(1); scope <= V75MaxNetworks; scope++ {
		for j := uint64(1); j <= V75MaxEventsPerNetwork+4; j++ {
			if err := m.Record(g, v75Entry(scope, j, 36, V75LocalSendSuccess, true), 36); err != nil {
				t.Fatalf("%d/%d: %v", scope, j, err)
			}
		}
		if len(m.scopes[v75ID(scope)]) != V75MaxEventsPerNetwork {
			t.Fatal("scope overflow")
		}
	}
	if err := m.Record(g, v75Entry(65, 1, 36, V75LocalSendSuccess, true), 36); !errors.Is(err, ErrV75Rejected) {
		t.Fatalf("accepted scope overflow: %v", err)
	}
	s, _ := m.Snapshot(v75ID(1), 36)
	if s.Events != V75MaxEventsPerNetwork {
		t.Fatalf("wrong retained events %+v", s)
	}
	if err := m.Reset(false); !errors.Is(err, ErrV75Rejected) {
		t.Fatal("unauthorized clear")
	}
	if err := m.Reset(true); err != nil {
		t.Fatal(err)
	}
	if s, _ := m.Snapshot(v75ID(1), 36); s.Known {
		t.Fatal("reset did not clear")
	}
	var zero V75Memory
	if err := zero.Record(g, v75Entry(1, 1, 10, V75LocalSendSuccess, true), 10); err != nil {
		t.Fatal(err)
	}
}
func TestV75SingleSignalNotCorroboratedAndPeerGate(t *testing.T) {
	m := NewV75Memory()
	g := v75Gate()
	for i := uint64(1); i <= 12; i++ {
		if err := m.Record(g, v75Entry(1, i, i, V75LocalSendError, false), i); err != nil {
			t.Fatal(err)
		}
	}
	s, _ := m.Snapshot(v75ID(1), 12)
	if s.EvidenceQuality != V75SingleSignal {
		t.Fatalf("single-source amplification %+v", s)
	}
	if err := m.Record(g, v75Entry(1, 13, 13, V75AuthenticatedPeerAck, true), 13); err != nil {
		t.Fatal(err)
	}
	s, _ = m.Snapshot(v75ID(1), 13)
	if s.EvidenceQuality != V75Corroborated {
		t.Fatalf("failed corroboration %+v", s)
	}
}
func TestV75ReadPurityAndConcurrentWrites(t *testing.T) {
	m := NewV75Memory()
	g := v75Gate()
	const workers = 16
	var wg sync.WaitGroup
	for i := 1; i <= workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := uint64(1); j <= 8; j++ {
				// Each worker has a different scope; same logical timestamp.
				event := v75Entry(byte(i), j, 100, V75LocalSendSuccess, true)
				if err := m.Record(g, event, 100); err != nil {
					t.Errorf("record: %v", err)
				}
				_, err := m.Snapshot(v75ID(byte(i)), 100)
				if err != nil {
					t.Error(err)
				}
			}
		}(i)
	}
	wg.Wait()
	before := len(m.scopes)
	for i := 0; i < 100; i++ {
		_, err := m.Snapshot(v75ID(1), 4000)
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(m.scopes) != before {
		t.Fatal("read-only snapshot mutated state")
	}
}
