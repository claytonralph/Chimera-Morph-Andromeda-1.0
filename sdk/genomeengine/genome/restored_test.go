// SPDX-License-Identifier: Apache-2.0

package genome

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestTitanTokenZeroClockRateChange(t *testing.T) {
	var b HourlyBudget
	var hourly, capacity, rate atomic.Uint64
	capacity.Store(100)
	rate.Store(0)
	zero := time.Time{}
	if got := b.ReserveDevicePolicies(zero, 100, &hourly, &capacity, &rate); got != 100 {
		t.Fatal(got)
	}
	b.SetTokenPolicy(zero.Add(10*time.Second), 100, 10)
	if got := b.ReserveDevicePolicies(zero.Add(10*time.Second), 1, &hourly, &capacity, &rate); got != 0 {
		t.Errorf("new rate applied retroactively: %d", got)
	}
	// Separate instance: the old rate must settle before a decrease.
	var c HourlyBudget
	rate.Store(10)
	c.ReserveDevicePolicies(zero, 100, &hourly, &capacity, &rate)
	c.SetTokenPolicy(zero.Add(5*time.Second), 100, 0)
	if got, _ := c.TokenSnapshot(); got != 50 {
		t.Errorf("old rate settlement=%d want 50", got)
	}
}
