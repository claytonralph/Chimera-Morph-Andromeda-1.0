// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

func TestTimingPlanBoundaryAndInterBatch(t *testing.T) {
	var c TimingController
	now := time.Unix(1000, 0)
	if got := c.Plan(now, 2000, 5000, ^uint32(0)); got > 5*time.Millisecond || got < 0 {
		t.Fatalf("initial %v", got)
	}
	c.RecordAttempt(now)
	if got := c.Plan(now.Add(time.Millisecond), 0, 5000, 0); got != 4*time.Millisecond {
		t.Fatalf("gap %v", got)
	}
	if got := c.Plan(now.Add(10*time.Millisecond), 2000, 5000, 0); got != 0 {
		t.Fatalf("gap complete %v", got)
	}
	if got := c.Plan(now.Add(-time.Hour), 0, 5000, 0); got != 5*time.Millisecond {
		t.Fatalf("clock reversal %v", got)
	}
	if got := c.Plan(now, 2001, 0, 0); got != 0 {
		t.Fatalf("invalid jitter %v", got)
	}
	if got := c.Plan(now, 0, 5001, 0); got != 0 {
		t.Fatalf("invalid gap %v", got)
	}
}

func TestTimingResetAndMetrics(t *testing.T) {
	var c TimingController
	now := time.Now()
	c.RecordAttempt(now)
	c.RecordAttempt(now.Add(-time.Second))
	if got := c.Plan(now, 0, 3000, 0); got != 3*time.Millisecond {
		t.Fatalf("stale attempt %v", got)
	}
	c.RecordDelay(1500 * time.Microsecond)
	c.Reset()
	if got := c.Plan(now, 0, 3000, 0); got != 0 {
		t.Fatalf("reset %v", got)
	}
	count, total := c.Snapshot()
	if count != 1 || total != 1500 {
		t.Fatalf("diagnostics %d %d", count, total)
	}
}

func TestTimingConcurrent(t *testing.T) {
	var c TimingController
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			base := time.Unix(3000, 0)
			for j := 0; j < 500; j++ {
				d := c.Plan(base.Add(time.Duration(j)*time.Microsecond), 2000, 5000, uint32(i+j))
				if d < 0 || d > 5*time.Millisecond {
					t.Errorf("invalid delay %v", d)
					return
				}
				c.RecordAttempt(base.Add(time.Duration(j) * time.Microsecond))
				c.RecordDelay(d)
				if j%20 == 0 {
					c.Reset()
				}
				c.Snapshot()
			}
		}(i)
	}
	wg.Wait()
}

func TestTimingOldAttemptCannotRearmResetEpoch(t *testing.T) {
	var c TimingController
	base := time.Unix(888, 0)
	_, oldEpoch := c.PlanWithEpoch(base, 0, 5000, 0)
	c.Reset()
	c.RecordAttemptForEpoch(base.Add(time.Millisecond), oldEpoch)
	if delay := c.Plan(base.Add(2*time.Millisecond), 0, 5000, 0); delay != 0 {
		t.Fatalf("stale attempt rearmed pacing: %v", delay)
	}
	_, currentEpoch := c.PlanWithEpoch(base, 0, 5000, 0)
	c.RecordAttemptForEpoch(base.Add(time.Millisecond), currentEpoch)
	if delay := c.Plan(base.Add(2*time.Millisecond), 0, 5000, 0); delay != 4*time.Millisecond {
		t.Fatalf("current epoch completion missing: %v", delay)
	}
}
