// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

func TestV63PathBatchEvidence(t *testing.T) {
	tests := []struct {
		name    string
		sizes   []int
		padding []int
		want    int
		valid   bool
	}{
		{"single padded", []int{1452}, []int{32}, 1452, true},
		{"all padded", []int{1200, 1400}, []int{16, 32}, 1400, true},
		{"mixed with unpadded", []int{1500, 1200}, []int{0, 32}, 1500, false},
		{"keepalive mixed", []int{32, 1200}, []int{0, 40}, 1200, false},
		{"none padded", []int{1400}, []int{0}, 1400, false},
		{"invalid zero length", []int{0}, []int{1}, 0, false},
		{"padding exceeds payload", []int{10}, []int{11}, 10, false},
		{"negative padding", []int{1300}, []int{-1}, 1300, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var evidence PathBatchEvidence
			for i, n := range tt.sizes {
				evidence.Observe(n, tt.padding[i])
			}
			got, ok := evidence.LearningCandidate()
			if got != tt.want || ok != tt.valid {
				t.Fatalf("got size=%d ok=%t, want %d,%t", got, ok, tt.want, tt.valid)
			}
		})
	}
	var empty PathBatchEvidence
	if _, ok := empty.LearningCandidate(); ok {
		t.Fatal("empty batch must not teach path")
	}
}

func TestV63AmbiguousBatchesPreserveCeilingAndCount(t *testing.T) {
	var p PathController
	now := time.Unix(1000, 0)
	if !p.ObserveTooLargeAt(now, 1452) {
		t.Fatal("expected learning on genuine padded batch")
	}
	before, reductions := p.Snapshot()
	for i := 0; i < 100; i++ {
		p.ObserveAmbiguousOversize()
	}
	after, count := p.Snapshot()
	if before != after || reductions != count {
		t.Fatal("ambiguous observations must not ratchet ceiling")
	}
	if p.AmbiguousOversizeCount() != 100 {
		t.Fatal("missing observability for rejected evidence")
	}
	if got := p.ClampAt(now.Add(PathRecoveryQuietPeriod), 1452); got != 1452 {
		t.Fatalf("ambiguous batches extended recovery period: %d", got)
	}
	p.Reset()
	if p.AmbiguousOversizeCount() != 0 {
		t.Fatal("reset must clear per-path diagnostic counter")
	}
}

func TestV63ConcurrentAmbiguousPathObservations(t *testing.T) {
	var p PathController
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				p.ObserveAmbiguousOversize()
				_ = p.AmbiguousOversizeCount()
			}
		}()
	}
	wg.Wait()
	if got := p.AmbiguousOversizeCount(); got != 8000 {
		t.Fatalf("observations=%d", got)
	}
}
