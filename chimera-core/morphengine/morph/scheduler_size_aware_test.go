// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
)

func TestV61SchedulerPaddingCaps(t *testing.T) {
	tests := []struct{ cap, size, want int }{
		{96, -1, 0}, {96, 0, 0}, {0, 100, 0}, {-1, 100, 0},
		{96, 1, 96}, {96, 320, 96}, {96, 321, 48},
		{95, 900, 47}, {96, 901, 0}, {96, 1500, 0},
		{1, 400, 0}, {1, 319, 1},
	}
	for _, tt := range tests {
		if got := SchedulerPaddingCap(tt.cap, tt.size); got != tt.want {
			t.Fatalf("cap %d size %d: got %d want %d", tt.cap, tt.size, got, tt.want)
		}
	}
	for size := 1; size <= 2000; size++ {
		a := SchedulerPaddingCap(96, size)
		if a < 0 || a > 96 {
			t.Fatalf("out of bounds: %d: %d", size, a)
		}
	}
}

func TestV61SchedulerBatchEligibility(t *testing.T) {
	for n := -1; n <= 100; n++ {
		want := n > 0 && n <= 4
		if got := SchedulerPaceBatch(n, true); got != want {
			t.Fatalf("count %d", n)
		}
		if SchedulerPaceBatch(n, false) {
			t.Fatal("mixed or large batch paced")
		}
	}
}

func TestV61SchedulerConcurrentPureCalls(t *testing.T) {
	var w sync.WaitGroup
	for n := 0; n < 8; n++ {
		w.Add(1)
		go func() {
			defer w.Done()
			for i := 0; i < 10000; i++ {
				_ = SchedulerPaddingCap(96, i%1500)
				_ = SchedulerPaceBatch(i%7, i%2 == 0)
			}
		}()
	}
	w.Wait()
}
