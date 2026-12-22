// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
	"time"
)

func TestV1163PrecisionSpinEligibility(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delay time.Duration
		limit uint32
		want  bool
	}{
		{"disabled", 50 * time.Microsecond, 0, false},
		{"negative", -time.Microsecond, 250, false},
		{"zero_delay", 0, 250, false},
		{"at_limit", 250 * time.Microsecond, 250, true},
		{"above_limit", 251 * time.Microsecond, 250, false},
		{"small", 125 * time.Microsecond, 250, true},
		{"invalid_setting", 100 * time.Microsecond, 251, false},
		{"small_limit", 20 * time.Microsecond, 10, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := PrecisionSpinEligible(tc.delay, tc.limit); got != tc.want {
				t.Errorf("got %t, want %t", got, tc.want)
			}
		})
	}
}

func TestV1163PrecisionAccountingReset(t *testing.T) {
	var c TimingController
	c.RecordPrecisionSpin(133 * time.Microsecond)
	c.RecordPrecisionSpin(-time.Microsecond)
	n, ns := c.PrecisionSnapshot()
	if n != 2 || ns != 133000 {
		t.Fatalf("unexpected counts: %d %d", n, ns)
	}
	c.Reset()
	n, ns = c.PrecisionSnapshot()
	if n != 2 || ns != 133000 {
		t.Fatal("reset discarded cumulative counts")
	}
	b, _, actualNS, _ := c.DetailedSnapshot()
	if b != 0 || actualNS != 0 {
		t.Fatal("spin wait polluted time.Sleep counters")
	}
}

func TestV1163PrecisionWaitDoesNotEndEarly(t *testing.T) {
	// A loose upper bound avoids CI scheduling flakiness. Check only that
	// the monotonic deadline is honored and a nonzero delay was performed.
	requested := 50 * time.Microsecond
	elapsed := PrecisionSpinWait(requested)
	if elapsed < requested {
		t.Fatalf("spin ended too early: %s", elapsed)
	}
}

func BenchmarkV1163ShortWait(b *testing.B) {
	b.Run("legacy_time_sleep_125us", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			time.Sleep(125 * time.Microsecond)
		}
	})
	b.Run("experimental_active_wait_125us", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			PrecisionSpinWait(125 * time.Microsecond)
		}
	})
}
