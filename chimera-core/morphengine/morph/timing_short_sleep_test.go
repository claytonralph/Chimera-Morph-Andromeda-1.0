// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"math"
	"testing"
	"time"
)

func TestV1151ShortSleepSelection(t *testing.T) {
	cases := []struct {
		planned time.Duration
		min     uint32
		want    time.Duration
		skip    bool
	}{
		{25 * time.Microsecond, 0, 25 * time.Microsecond, false},
		{25 * time.Microsecond, 100, 0, true},
		{99 * time.Microsecond, 100, 0, true},
		{100 * time.Microsecond, 100, 100 * time.Microsecond, false},
		{101 * time.Microsecond, 100, 101 * time.Microsecond, false},
		{5 * time.Millisecond, 5000, 5 * time.Millisecond, false},
		{500 * time.Microsecond, MaxTimingMinSleepUS + 1, 500 * time.Microsecond, false},
		{0, 100, 0, false},
		{-time.Microsecond, 100, 0, false},
	}
	for _, tc := range cases {
		got, skipped := SelectTimingSleep(tc.planned, tc.min)
		if got != tc.want || skipped != tc.skip {
			t.Errorf("SelectTimingSleep(%v,%d): %v,%t want %v,%t", tc.planned, tc.min, got, skipped, tc.want, tc.skip)
		}
	}
}

func TestV1151MeasuredDelayAndSaturation(t *testing.T) {
	var c TimingController
	c.RecordMeasuredDelay(25*time.Microsecond, 1100*time.Microsecond)
	c.RecordShortSkip()
	c.RecordMeasuredDelay(100*time.Microsecond, 300*time.Microsecond)
	c.Reset()
	count, requested, actual, skipped := c.DetailedSnapshot()
	if count != 2 || requested != 125 || actual != 1400_000 || skipped != 1 {
		t.Fatalf("unexpected totals: %d %d %d %d", count, requested, actual, skipped)
	}
	c.RecordMeasuredDelay(-time.Microsecond, time.Second)
	c.RecordMeasuredDelay(50*time.Microsecond, -time.Second)
	count, requested, actual, skipped = c.DetailedSnapshot()
	if count != 3 || requested != 175 || actual != 1400_000 || skipped != 1 {
		t.Fatalf("invalid duration handling: %d %d %d %d", count, requested, actual, skipped)
	}
	if saturatedTimingAdd(math.MaxUint64-1, 10) != math.MaxUint64 {
		t.Fatal("saturating counter overflowed")
	}
}
