// SPDX-License-Identifier: Apache-2.0

// V11.34: device-scoped budget for non-actuating research workers.
package chimeramorph

import (
	"math"
	"sync"
	"time"
)

// V1134MaxWorkers caps concurrently running research evaluations per device.
// There is no background worker, buffered queue, or scheduler tick.
const V1134MaxWorkers uint32 = 8

type V1134Budget struct {
	mu                           sync.Mutex
	active, peak                 uint32
	started, completed, rejected uint64
}

type V1134BudgetReadout struct {
	Active, Peak, Limit          uint32
	Started, Completed, Rejected uint64
	LiveAuthority                string
}

// Snapshot returns a consistent telemetry sample. Zero value is ready to use.
func (b *V1134Budget) Snapshot() V1134BudgetReadout {
	out := V1134BudgetReadout{Limit: V1134MaxWorkers, LiveAuthority: "none"}
	if b == nil {
		return out
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out.Active, out.Peak = b.active, b.peak
	out.Started, out.Completed, out.Rejected = b.started, b.completed, b.rejected
	return out
}

// acquire reserves worker capacity without allocating a heap lease. Most
// packet-path events are rejected later by the per-peer journal's single-flight
// or 250ms admission gate, so that rejection path must allocate nothing.
// The caller releases each successful reservation exactly once.
func (b *V1134Budget) acquire() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.active >= V1134MaxWorkers || b.started == math.MaxUint64 {
		if b.rejected < math.MaxUint64 {
			b.rejected++
		}
		return false
	}
	b.active++
	if b.active > b.peak {
		b.peak = b.active
	}
	return true
}

func (b *V1134Budget) markStarted() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.started++
}

// release is invoked exactly once for each successful acquire. Rejected
// journal reservations have not started a worker and do not count as completed.
func (b *V1134Budget) release(started bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.active > 0 {
		b.active--
	}
	if started && b.completed < math.MaxUint64 {
		b.completed++
	}
}

// V1134Dispatch additionally limits research concurrency ACROSS peers of the
// same device. Capacity is reserved before the per-peer journal reservation.
// Rejected research events never delay packet processing or enqueue work.
// No authority, transport setter or network I/O is introduced by this API.
func V1134Dispatch(b *V1134Budget, j *V1125Journal, started time.Time, researchOnly func(uint64)) bool {
	if b == nil || j == nil || researchOnly == nil {
		return false
	}
	if !b.acquire() {
		return false
	}
	token := j.Reserve(started)
	if token == 0 {
		b.release(false)
		return false
	}
	b.markStarted()
	go func() {
		defer b.release(true)
		defer func() {
			if recover() != nil {
				j.AbortOwned(token, time.Now(), "research_worker_panic")
			} else {
				j.AbortOwned(token, time.Now(), "research_worker_incomplete")
			}
		}()
		researchOnly(token)
	}()
	return true
}
