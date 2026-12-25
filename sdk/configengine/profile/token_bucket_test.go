// SPDX-License-Identifier: Apache-2.0

package profile

import (
	"testing"
	"time"

	genome "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/genomeengine/genome"
)

// The configured bucket reaches the device and limits a burst of padding to
// its capacity, then refills at its rate.
func TestTokenBucketReachesTheDevice(t *testing.T) {
	cfg := InterfaceConfig{ChimeraGenome: true, ChimeraHourlyBudget: 1 << 20, ChimeraTokenCapacity: 1000, ChimeraTokenRate: 100}
	device := cfg.EngineConfiguration()
	if device.GenomeTokenCapacity.Load() != 1000 || device.GenomeTokenRefill.Load() != 100 {
		t.Fatalf("device bucket %d/%d", device.GenomeTokenCapacity.Load(), device.GenomeTokenRefill.Load())
	}
	var budget genome.HourlyBudget
	now := time.Unix(1000, 0)
	reserve := func(at time.Time, n int) int {
		return budget.ReserveDevicePolicies(at, n, &device.GenomeHourlyBudget, &device.GenomeTokenCapacity, &device.GenomeTokenRefill)
	}
	got := 0
	for i := 0; i < 50; i++ {
		got += reserve(now, 64)
	}
	if got > 1000 {
		t.Fatalf("burst of %d bytes passed a 1000-byte bucket", got)
	}
	if got < 900 {
		t.Fatalf("bucket allowed only %d of its 1000-byte burst", got)
	}
	if n := reserve(now.Add(2*time.Second), 64); n == 0 || n > 64 {
		t.Fatalf("after 2 s at 100 B/s the bucket allowed %d bytes", n)
	}
}

func TestTokenBucketOff(t *testing.T) {
	cfg := InterfaceConfig{ChimeraGenome: true, ChimeraHourlyBudget: 1 << 20}
	device := cfg.EngineConfiguration()
	var budget genome.HourlyBudget
	now := time.Unix(1000, 0)
	got := 0
	for i := 0; i < 50; i++ {
		got += budget.ReserveDevicePolicies(now, 64, &device.GenomeHourlyBudget, &device.GenomeTokenCapacity, &device.GenomeTokenRefill)
	}
	if got != 50*64 {
		t.Fatalf("with the bucket off only the hourly budget applies; got %d bytes", got)
	}
}

// A small default burst rejects a larger all-or-nothing request; an explicit
// larger burst can exercise the independent hourly ceiling without bypassing
// token accounting. Refill cannot replenish the exhausted hourly allowance.
func TestSmallHourlyBudgetAndExplicitBurst(t *testing.T) {
	now := time.Unix(1000, 0)
	for _, capacity := range []uint64{2, 128} {
		cfg := InterfaceConfig{ChimeraGenome: true, ChimeraHourlyBudget: 128, ChimeraTokenCapacity: capacity, ChimeraTokenRate: 1}
		device := cfg.EngineConfiguration()
		var budget genome.HourlyBudget
		reserve := func(at time.Time, n int) int {
			return budget.ReserveDevicePolicies(at, n, &device.GenomeHourlyBudget, &device.GenomeTokenCapacity, &device.GenomeTokenRefill)
		}
		if capacity == 2 {
			if got := reserve(now, 16); got != 0 {
				t.Fatalf("two-byte burst allowed %d bytes", got)
			}
			if got := reserve(now, 2); got != 2 {
				t.Fatalf("small padding request reserved %d bytes", got)
			}
			continue
		}
		for i := 0; i < 8; i++ {
			if got := reserve(now, 16); got != 16 {
				t.Fatalf("reservation %d allowed %d bytes", i, got)
			}
		}
		if got := reserve(now.Add(time.Minute), 16); got != 0 {
			t.Fatalf("exhausted hourly budget allowed %d bytes after token refill", got)
		}
	}
}
