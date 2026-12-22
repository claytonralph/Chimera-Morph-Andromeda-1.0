// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

// Rejected admissions occur on every packet when full research instrumentation
// is enabled. They must neither allocate nor change the worker accounting.
func TestV11114RejectedResearchNoHeapLease(t *testing.T) {
	var budget V1134Budget
	var journal V1125Journal
	now := time.Now()
	token := journal.Reserve(now)
	if token == 0 {
		t.Fatal("failed to reserve journal")
	}
	noop := func(uint64) { t.Error("unexpected worker dispatched") }
	if n := testing.AllocsPerRun(1000, func() {
		if V1134Dispatch(&budget, &journal, now, noop) {
			t.Error("busy journal admitted")
		}
	}); n != 0 {
		t.Fatalf("rejected admission allocated %.2f objects per call", n)
	}
	r := budget.Snapshot()
	if r.Active != 0 || r.Started != 0 || r.Completed != 0 || r.Peak != 1 || r.Rejected != 0 {
		t.Fatalf("unexpected accounting after rejected reservations: %+v", r)
	}
	journal.AbortOwned(token, now, "research_worker_incomplete")
}

func TestV11114ParallelRejectedResearchNoCapacityLeak(t *testing.T) {
	var budget V1134Budget
	var journal V1125Journal
	now := time.Now()
	token := journal.Reserve(now)
	if token == 0 {
		t.Fatal("failed to reserve journal")
	}
	const goroutines, attempts = 16, 400
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < attempts; j++ {
				if V1134Dispatch(&budget, &journal, now, func(uint64) { t.Error("unexpected worker") }) {
					t.Error("busy journal admitted")
				}
			}
		}()
	}
	wg.Wait()
	r := budget.Snapshot()
	if r.Active != 0 || r.Started != 0 || r.Completed != 0 || r.Peak > V1134MaxWorkers {
		t.Fatalf("worker budget leaked under concurrent rejection: %+v", r)
	}
	journal.AbortOwned(token, now, "research_worker_incomplete")
}
