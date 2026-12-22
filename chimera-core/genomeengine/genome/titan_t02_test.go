// SPDX-License-Identifier: Apache-2.0

package genome

import (
	"sync/atomic"
	"testing"
	"time"
)

func BenchmarkTitanDeviceReserve(b *testing.B) {
	var h HourlyBudget
	var hourly, capacity, rate atomic.Uint64
	hourly.Store(MaxHourlyBudgetBytes)
	capacity.Store(MaxTokenCapacityBytes)
	now := time.Unix(1000, 0)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		h.ReserveDevicePolicies(now, 1, &hourly, &capacity, &rate)
	}
}
