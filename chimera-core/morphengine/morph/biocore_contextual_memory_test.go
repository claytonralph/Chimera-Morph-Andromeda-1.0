// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"bytes"
	"sync"
	"testing"
	"time"
)

func v96Fixture(t *testing.T) (*V95Evolver, *V96Memory, time.Time, V75NetworkID) {
	t.Helper()
	_, e, now := v95Fixture(t)
	net := e.scope.Network
	m, err := NewV96Memory(net)
	if err != nil {
		t.Fatal(err)
	}
	return e, m, *now, net
}
func v96Key() []byte { return bytes.Repeat([]byte{0x94}, 32) }

func TestV96CaptureAcceptedOnlyAndAdvisory(t *testing.T) {
	e, m, now, _ := v96Fixture(t)
	if got, err := m.Capture(e, now); err != nil || got != 0 {
		t.Fatalf("initial capture %d %v", got, err)
	}
	p, err := e.Propose(v94Authority(), 2)
	if err != nil {
		t.Fatal(err)
	}
	// Rejected study does not appear in V9.5 memory.
	if got, err := m.Capture(e, now); err != nil || got != 0 {
		t.Fatalf("pending leaked %d %v", got, err)
	}
	study := v94Study(e.explorer.core.fusion.hub, now, 171, p.Genome.Profile, 90)
	if err = e.Record(p.ID, v94Gate(), v94Authority(), study); err != nil {
		t.Fatal(err)
	}
	if got, err := m.Capture(e, now); err != nil || got != 1 {
		t.Fatalf("capture %d %v", got, err)
	}
	if got, err := m.Capture(e, now); err != nil || got != 0 {
		t.Fatalf("replayed %d %v", got, err)
	}
	if advice, err := m.Suggest(p.Context, 2, p.Genome.Profile, now); err != nil || advice.Samples != 0 || advice.LiveAuthority != "none" {
		t.Fatalf("single trial trusted %+v %v", advice, err)
	}
	records := m.Snapshot(now)
	if len(records) != 1 {
		t.Fatal(records)
	}
	records[0].Advantage = -200
	if m.Snapshot(now)[0].Advantage < 0 {
		t.Fatal("external snapshot mutation")
	}
}

func TestV96StopConcurrentSnapshotAndExport(t *testing.T) {
	_, m, now, _ := v96Fixture(t)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_, _ = m.Encode(v96Key(), now)
				_ = m.Snapshot(now)
			}
		}()
	}
	m.Stop()
	wg.Wait()
	if _, err := m.Encode(v96Key(), now); err == nil {
		t.Fatal("export after stop")
	}
	if len(m.Snapshot(now)) != 0 {
		t.Fatal("memory survived shutdown")
	}
}
