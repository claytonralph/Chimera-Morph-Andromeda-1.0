// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

func TestV11113BehaviorCountsBoundedOutOfOrderSamples(t *testing.T) {
	var c BehaviorController
	base := time.Unix(10000, 0)
	c.Observe(base, 100)
	// Force the calls to arrive out of order, as when two encryption workers
	// capture their timestamps before contending on the classifier mutex.
	for i := 0; i < 24; i++ {
		s := c.Observe(base.Add(-time.Duration(i%10+1)*time.Millisecond), 1200)
		if i >= 15 && s != TrafficBulk {
			t.Fatalf("recent reordered samples were dropped: count=%d state=%v", c.count, s)
		}
	}
	if c.count != 25 || c.large != 24 {
		t.Fatalf("reordered samples lost: count=%d large=%d", c.count, c.large)
	}
	// Historic samples outside the bucket remain rejected.
	c.Observe(base.Add(-trafficSlice-time.Nanosecond), 1200)
	if c.count != 25 || c.large != 24 {
		t.Fatalf("outdated samples changed window: count=%d large=%d", c.count, c.large)
	}
	// A sample arriving exactly one slice behind is still admissible.
	c.Observe(base.Add(-trafficSlice), 1200)
	if c.count != 26 || c.large != 25 {
		t.Fatal("one-slice reordering boundary was rejected")
	}
}

func TestV11113BehaviorConcurrentReorderedObservations(t *testing.T) {
	var c BehaviorController
	base := time.Unix(20000, 0)
	// One worker advances the clock, while others submit older timestamps.
	c.Observe(base.Add(10*time.Millisecond), 1100)
	const workers, perWorker = 16, 200
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for j := 0; j < perWorker; j++ {
				c.Observe(base.Add(time.Duration(w)*time.Microsecond), 1100)
			}
		}(w)
	}
	wg.Wait()
	if c.count != workers*perWorker+1 || c.large != workers*perWorker+1 {
		t.Fatalf("parallel observations dropped: count=%d large=%d", c.count, c.large)
	}
	if state, _, _ := c.Snapshot(); state != TrafficBulk {
		t.Fatalf("unexpected parallel classifier state: %v", state)
	}
}
