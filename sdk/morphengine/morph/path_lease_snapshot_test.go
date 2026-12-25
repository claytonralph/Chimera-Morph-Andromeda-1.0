// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

func TestV68PathLeaseSnapshotPureAndQuietPeriod(t *testing.T) {
	var p PathController
	t0 := time.Unix(123456, 0)
	empty := p.RecoverySnapshotAt(t0)
	if empty.Pending || empty.NextProbeIn != 0 || empty.LearnedCeiling != 0 {
		t.Fatalf("wrong empty %+v", empty)
	}
	p.ObserveAmbiguousOversize()
	if p.RecoverySnapshotAt(t0).AmbiguousOversize != 1 {
		t.Fatal("counter lost")
	}
	p.ObserveTooLargeAt(t0, 1452)
	snapshot := p.RecoverySnapshotAt(t0)
	if !snapshot.Pending || snapshot.LearnedCeiling != 1420 || snapshot.NextProbeIn != PathRecoveryQuietPeriod || snapshot.Reductions != 1 {
		t.Fatalf("wrong lease %+v", snapshot)
	}
	if at := p.RecoverySnapshotAt(t0.Add(PathRecoveryQuietPeriod)); at.NextProbeIn != 0 || !at.Pending {
		t.Fatalf("should await ordinary send %+v", at)
	}
	for i := 0; i < 200; i++ {
		p.RecoverySnapshotAt(t0.Add(24 * time.Hour))
	}
	actual, _ := p.Snapshot()
	if actual != 1420 {
		t.Fatal("observability advanced clamp")
	}
	if got := p.ClampAt(t0.Add(PathRecoveryQuietPeriod), 1452); got != 1452 {
		t.Fatalf("ordinary send probe failed %d", got)
	}
	recovered := p.RecoverySnapshotAt(t0.Add(PathRecoveryQuietPeriod))
	if recovered.Pending || recovered.NextProbeIn != 0 {
		t.Fatalf("stale pending recovery %+v", recovered)
	}
}
func TestV68PathLeaseDoesNotRewindOrPrematurelyAdvance(t *testing.T) {
	var p PathController
	t0 := time.Unix(4321, 0)
	if !p.ObserveTooLargeAt(t0, 1452) {
		t.Fatal("missing initial reduction")
	}
	for i := 1; i < 4; i++ {
		if p.ObserveTooLargeAt(t0.Add(time.Duration(i)*time.Second), 1452) {
			t.Fatal("repeated event admitted")
		}
	}
	ready := t0.Add(PathRecoveryQuietPeriod)
	if p.RecoverySnapshotAt(ready.Add(-time.Nanosecond)).NextProbeIn != time.Nanosecond {
		t.Fatal("off by one")
	}
	if got := p.ClampAt(ready, 1452); got != 1452 {
		t.Fatalf("probe failed %d", got)
	}
	if p.RecoverySnapshotAt(ready).Pending {
		t.Fatal("recovery must complete")
	}
	p.ObserveTooLargeAt(t0, 1452)
	if p.RecoverySnapshotAt(ready).Pending {
		t.Fatal("stale failure rewound timer")
	}
	p.Reset()
	if p.RecoverySnapshotAt(ready).Pending {
		t.Fatal("reset must clear pending")
	}
}
func TestV68SnapshotConcurrentWithLearner(t *testing.T) {
	var p PathController
	now := time.Unix(3456, 0)
	var wg sync.WaitGroup
	for id := 0; id < 8; id++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 400; i++ {
				if id%2 == 0 {
					p.ObserveTooLargeAt(now.Add(time.Duration(i)*time.Second), 1452)
				} else {
					p.RecoverySnapshotAt(now.Add(time.Duration(i) * time.Second))
					p.ClampAt(now.Add(time.Duration(i)*time.Second), 1452)
				}
			}
		}(id)
	}
	wg.Wait()
	state := p.RecoverySnapshotAt(now.Add(time.Hour))
	if state.LearnedCeiling < 0 || state.NextProbeIn < 0 {
		t.Fatalf("invalid state %+v", state)
	}
}
