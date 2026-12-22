// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

import (
	"sync"
	"testing"
)

// Model the adapter's documented endpoint-lock contract, with revoked timer
// generations and cancellation interleaved before callbacks are delivered.
func TestTitanRevokedGenerationReplay(t *testing.T) {
	var mu sync.Mutex
	s := SchedulerState{HopGeneration: 1, AutoHopGeneration: 1}
	var wg sync.WaitGroup
	for g := uint64(1); g <= 128; g++ {
		mu.Lock()
		s.RevokePortTimer()
		s.RevokeAutoTimer()
		mu.Unlock()
		wg.Add(1)
		go func(old uint64) {
			defer wg.Done()
			mu.Lock()
			defer mu.Unlock()
			if s.RecordPortStart(old, true) || s.RecordAutoPortStart(old, true) {
				t.Errorf("revoked callback %d admitted", old)
			}
		}(g)
	}
	wg.Wait()
	if s.HopAttempts != 0 || s.AutoHopAttempts != 0 {
		t.Fatal("stale starts changed accounting")
	}
	if !s.RecordPortStart(s.HopGeneration, true) || !s.RecordAutoPortStart(s.AutoHopGeneration, true) {
		t.Fatal("current generation rejected")
	}
}
