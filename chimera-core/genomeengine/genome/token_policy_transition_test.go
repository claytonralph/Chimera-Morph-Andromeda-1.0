// SPDX-License-Identifier: Apache-2.0

package genome

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A UAPI change is a timestamped event, not an unrelated atomic swap.
func TestV451RateDecreaseAtActualTransition(t *testing.T) {
	var b HourlyBudget
	var hourly, cap, rate atomic.Uint64
	cap.Store(100)
	rate.Store(1)
	t0 := time.Unix(10000, 0)
	if got := b.ReserveDevicePolicies(t0, 100, &hourly, &cap, &rate); got != 100 {
		t.Fatalf("initial %d", got)
	}
	b.SetTokenPolicy(t0.Add(time.Second), 100, 0)
	rate.Store(0)
	if got := b.ReserveDevicePolicies(t0.Add(10*time.Second), 5, &hourly, &cap, &rate); got != 0 {
		t.Fatalf("retroactive credit %d", got)
	}
	if got := b.ReserveDevicePolicies(t0.Add(10*time.Second), 1, &hourly, &cap, &rate); got != 1 {
		t.Fatalf("old rate earned one real byte before change, got %d", got)
	}
	if got := b.ReserveDevicePolicies(t0.Add(11*time.Second), 1, &hourly, &cap, &rate); got != 0 {
		t.Fatalf("rate zero still refilling %d", got)
	}
	b.SetTokenPolicy(t0.Add(11*time.Second), 100, 5)
	rate.Store(5)
	if got := b.ReserveDevicePolicies(t0.Add(12*time.Second), 5, &hourly, &cap, &rate); got != 5 {
		t.Fatalf("new rate not working %d", got)
	}
}

func TestV451PauseDoesNotAccrueAndReenableDoesNotMint(t *testing.T) {
	var b HourlyBudget
	var hourly, cap, rate atomic.Uint64
	cap.Store(100)
	rate.Store(1)
	t0 := time.Unix(12000, 0)
	if got := b.ReserveDevicePolicies(t0, 100, &hourly, &cap, &rate); got != 100 {
		t.Fatal(got)
	}
	b.SetTokenPolicy(t0.Add(time.Second), 0, 1)
	cap.Store(0)
	if got := b.ReserveDevicePolicies(t0.Add(9*time.Second), 1000, &hourly, &cap, &rate); got != 1000 {
		t.Fatalf("disabled must not block real optional padding: %d", got)
	}
	b.SetTokenPolicy(t0.Add(10*time.Second), 100, 1)
	cap.Store(100)
	if got := b.ReserveDevicePolicies(t0.Add(10*time.Second), 2, &hourly, &cap, &rate); got != 0 {
		t.Fatalf("accrued through pause %d", got)
	}
	if got := b.ReserveDevicePolicies(t0.Add(10*time.Second), 1, &hourly, &cap, &rate); got != 1 {
		t.Fatalf("lost legitimate credit %d", got)
	}
	if got := b.ReserveDevicePolicies(t0.Add(11*time.Second), 1, &hourly, &cap, &rate); got != 1 {
		t.Fatalf("new refill failed %d", got)
	}
}

func TestV451HardHourUnaffectedByPolicyChanges(t *testing.T) {
	var b HourlyBudget
	var hard, cap, rate atomic.Uint64
	hard.Store(100)
	cap.Store(100)
	rate.Store(0)
	t0 := time.Unix(13000, 0)
	if got := b.ReserveDevicePolicies(t0, 100, &hard, &cap, &rate); got != 100 {
		t.Fatal(got)
	}
	for i := 0; i < 100; i++ {
		b.SetTokenPolicy(t0.Add(time.Duration(i)*time.Millisecond), 0, 0)
		b.SetTokenPolicy(t0.Add(time.Duration(i)*time.Millisecond), 100, 0)
		if got := b.ReserveDevicePolicies(t0.Add(time.Duration(i)*time.Millisecond), 1, &hard, &cap, &rate); got != 0 {
			t.Fatalf("cap reset on policy change %d", got)
		}
	}
	if used, _ := b.Snapshot(); used != 100 {
		t.Fatalf("hard used=%d", used)
	}
	if got := b.ReserveDevicePolicies(t0.Add(time.Hour), 1, &hard, &cap, &rate); got != 0 {
		t.Fatalf("token should remain exhausted %d", got)
	}
}

func TestV451ConcurrentTimestampedUpdates(t *testing.T) {
	var b HourlyBudget
	var hard, cap, rate atomic.Uint64
	hard.Store(2000)
	cap.Store(100)
	rate.Store(20)
	var wg sync.WaitGroup
	t0 := time.Unix(15000, 0)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			now := t0.Add(time.Duration(i) * time.Millisecond)
			b.SetTokenPolicy(now, uint64(1+i%100), uint64(i%200))
		}
	}()
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 3000; j++ {
				v := b.ReserveDevicePolicies(t0.Add(3*time.Second), 1, &hard, &cap, &rate)
				if v != 0 && v != 1 {
					t.Errorf("bad reservation %d", v)
				}
			}
		}()
	}
	wg.Wait()
	if used, _ := b.Snapshot(); used > 2000 {
		t.Fatalf("used=%d", used)
	}
}
