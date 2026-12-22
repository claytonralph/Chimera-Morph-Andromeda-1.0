// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

func TestV1134GlobalCapAcrossPeers(t *testing.T) {
	budget := new(V1134Budget)
	held := make(chan struct{})
	entered := make(chan struct{}, V1134MaxWorkers)
	done := make(chan struct{}, V1134MaxWorkers)
	for i := uint32(0); i < V1134MaxWorkers; i++ {
		j := new(V1125Journal)
		if !V1134Dispatch(budget, j, time.Now(), func(token uint64) {
			entered <- struct{}{}
			<-held
			j.FinishOwned(token, v1125GoodEvent(), time.Now())
			done <- struct{}{}
		}) {
			t.Fatalf("worker %d unexpectedly blocked", i)
		}
	}
	for i := uint32(0); i < V1134MaxWorkers; i++ {
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("worker did not start")
		}
	}
	if V1134Dispatch(budget, new(V1125Journal), time.Now(), func(uint64) { t.Error("over cap") }) {
		t.Fatal("capacity bypass")
	}
	r := budget.Snapshot()
	if r.Active != V1134MaxWorkers || r.Peak != V1134MaxWorkers || r.Rejected != 1 || r.LiveAuthority != "none" {
		t.Fatalf("unexpected snapshot %+v", r)
	}
	close(held)
	for i := uint32(0); i < V1134MaxWorkers; i++ {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("worker stalled")
		}
	}
	deadline := time.After(3 * time.Second)
	for {
		r = budget.Snapshot()
		if r.Active == 0 && r.Completed == uint64(V1134MaxWorkers) {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("leak %+v", r)
		default:
			time.Sleep(time.Millisecond)
		}
	}
	if !V1134Dispatch(budget, new(V1125Journal), time.Now(), func(uint64) {}) {
		t.Fatal("no capacity after completed workers")
	}
}

func TestV1134EarlyExitPanicAndJournalGate(t *testing.T) {
	var b V1134Budget
	var j V1125Journal
	if V1134Dispatch(nil, &j, time.Now(), func(uint64) {}) || V1134Dispatch(&b, nil, time.Now(), func(uint64) {}) || V1134Dispatch(&b, &j, time.Now(), nil) {
		t.Fatal("nil dispatch")
	}
	now := time.Now()
	entered := make(chan struct{})
	held := make(chan struct{})
	if !V1134Dispatch(&b, &j, now, func(uint64) { close(entered); <-held; panic("test panic") }) {
		t.Fatal("dispatch failed")
	}
	<-entered
	if V1134Dispatch(&b, &j, now.Add(time.Second), func(uint64) { t.Error("overlap") }) {
		t.Fatal("overlap admitted")
	}
	if r := b.Snapshot(); r.Active != 1 || r.Completed != 0 || r.Started != 1 { // Rejected per-peer reservation never launches a worker.
		t.Fatalf("bad rejected reservation accounting: %+v", r)
	}
	close(held)
	deadline := time.After(3 * time.Second)
	for {
		r := b.Snapshot()
		if r.Active == 0 && r.Completed == 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("panic leaked capacity: %+v", r)
		default:
			time.Sleep(time.Millisecond)
		}
	}
	if got := j.Read(time.Now(), true, 1, V1010RuntimeStats{}, V102LiveReadout{}, V103MemoryReadout{}); got.Reason != "research_worker_panic" {
		t.Fatalf("panic not captured: %+v", got)
	}
}

func TestV1134ConcurrentSaturation(t *testing.T) {
	var b V1134Budget
	const attempts = 200
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			j := new(V1125Journal)
			V1134Dispatch(&b, j, time.Now(), func(token uint64) {
				time.Sleep(5 * time.Millisecond)
				j.AbortOwned(token, time.Now(), "research_worker_incomplete")
			})
		}()
	}
	close(start)
	wg.Wait()
	deadline := time.After(3 * time.Second)
	for {
		r := b.Snapshot()
		if r.Active == 0 {
			if r.Peak > V1134MaxWorkers || r.Completed != r.Started {
				t.Fatalf("invalid accounting: %+v", r)
			}
			break
		}
		select {
		case <-deadline:
			t.Fatal("workers stuck")
		default:
			time.Sleep(time.Millisecond)
		}
	}
}
