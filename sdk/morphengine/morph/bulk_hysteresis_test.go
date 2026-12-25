// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

func TestV522RollingWindowStability(t *testing.T) {
	for _, rate := range []int{20, 100} {
		var c BehaviorController
		base := time.Unix(1000, 0)
		interval := time.Second / time.Duration(rate)
		for i := 0; i < rate*12; i++ {
			state := c.Observe(base.Add(time.Duration(i)*interval), 1100)
			if i >= rate*2 && state != TrafficBulk {
				t.Fatalf("%d pps flapped at %d: %v", rate, i, state)
			}
		}
		if state := c.Observe(base.Add(20*time.Second), 100); state != TrafficIdleGap {
			t.Fatalf("idle after %dpps: %v", rate, state)
		}
	}
}

func TestV522BulkHysteresisAndExit(t *testing.T) {
	var c BehaviorController
	base := time.Unix(1234, 0)
	for i := 0; i < 60; i++ {
		c.Observe(base.Add(time.Duration(i)*20*time.Millisecond), 1000)
	}
	if state := c.Observe(base.Add(2*time.Second), 100); state != TrafficBulk {
		t.Fatal("brief dip must not demote bulk")
	}
	for i := 0; i < 8; i++ {
		c.Observe(base.Add(2*time.Second+time.Duration(i)*450*time.Millisecond), 100)
	}
	if state := c.Observe(base.Add(6*time.Second), 100); state != TrafficInteractive {
		t.Fatalf("did not exit long low-rate interval: %v", state)
	}
}

func TestV522QueueDelayBoundaries(t *testing.T) {
	now := time.Unix(123, 0)
	for _, tc := range []struct{ age, req, want time.Duration }{
		{0, 2 * time.Millisecond, 2 * time.Millisecond},
		{4 * time.Millisecond, 4 * time.Millisecond, 1 * time.Millisecond},
		{5 * time.Millisecond, 2 * time.Millisecond, 0},
		{20 * time.Millisecond, 5 * time.Millisecond, 0},
	} {
		got := BoundQueueDelay(now.Add(-tc.age), now, tc.req)
		if got != tc.want {
			t.Fatalf("age %v requested %v: got %v, want %v", tc.age, tc.req, got, tc.want)
		}
	}
	if BoundQueueDelay(now.Add(time.Millisecond), now, time.Millisecond) != 0 {
		t.Fatal("future queue timestamp must not delay")
	}
	if BoundQueueDelay(time.Time{}, now, time.Millisecond) != 0 {
		t.Fatal("unset queue timestamp must not delay")
	}
	if BoundQueueDelay(now, now, -time.Second) != 0 {
		t.Fatal("negative delay must not delay")
	}
}

func TestV522ConcurrentObservationAndReset(t *testing.T) {
	var c BehaviorController
	var wg sync.WaitGroup
	base := time.Unix(8000, 0)
	for j := 0; j < 8; j++ {
		wg.Add(1)
		go func(j int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				if i%131 == 0 && j == 0 {
					c.Reset()
				}
				got := c.Observe(base.Add(time.Duration(i*10+j)*time.Millisecond), 800+i%400)
				if got > TrafficBulk {
					t.Errorf("invalid state %d", got)
					return
				}
			}
		}(j)
	}
	wg.Wait()
}
