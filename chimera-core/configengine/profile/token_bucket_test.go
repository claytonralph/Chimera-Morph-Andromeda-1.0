// SPDX-License-Identifier: Apache-2.0

package profile

import (
	"testing"
	"time"

	genome "chimera.dev/genomeengine/genome"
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
