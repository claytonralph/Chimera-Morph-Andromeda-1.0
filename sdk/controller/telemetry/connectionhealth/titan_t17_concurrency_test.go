// SPDX-License-Identifier: Apache-2.0

// Original private Chimera laboratory contribution.
package connectionhealth

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// A deterministic barrier establishes invalidation before delayed completions.
// A second batch races duplicate callbacks on a single new ticket.
func TestTitanGenerationAndDuplicateCallbacks(t *testing.T) {
	const workers = 16
	h, s := newLab(t)
	healthy(t, h, s, start)
	stale := issue(t, h, s, start)
	ready, release := make(chan struct{}, workers), make(chan struct{})
	results := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ready <- struct{}{}
			<-release
			results <- h.CompleteProbe(stale, Success, start.Add(time.Second))
		}()
	}
	for i := 0; i < workers; i++ {
		<-ready
	}
	current, err := h.Begin(2, start.Add(time.Second))
	close(release)
	wg.Wait()
	close(results)
	if err != nil {
		t.Fatal(err)
	}
	for err := range results {
		if !errors.Is(err, ErrScope) {
			t.Fatalf("late generation accepted: %v", err)
		}
	}
	now := start.Add(time.Second)
	v := expect(t, h, now, Initialising)
	if v.ProbePending || v.ConsecutiveSuccesses != 0 || v.EvidenceFresh {
		t.Fatal(v)
	}
	current = signal(t, h, current, HandshakeObserved, now)
	ticket := issue(t, h, current, now)
	release = make(chan struct{})
	results = make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); <-release; results <- h.CompleteProbe(ticket, Success, now) }()
	}
	close(release)
	wg.Wait()
	close(results)
	accepted := 0
	for err := range results {
		if err == nil {
			accepted++
		} else if !errors.Is(err, ErrProbe) {
			t.Fatal(err)
		}
	}
	if accepted != 1 {
		t.Fatalf("accepted %d duplicate callbacks", accepted)
	}
	v = expect(t, h, now, Authenticated)
	if v.ConsecutiveSuccesses != 1 || v.ProbePending {
		t.Fatal(v)
	}
	exchange(t, h, current, now, Success)
	expect(t, h, now, Operational)
}
