// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
	"time"
)

// These are isolated controller microbenchmarks, not full-device throughput.
func BenchmarkV32ControllerNextParallel(b *testing.B) {
	var controller Controller
	now := time.Now()
	b.RunParallel(func(pb *testing.PB) {
		var n uint32
		for pb.Next() {
			controller.Next(now, n)
			n += 37
		}
	})
}

func BenchmarkV32FeedbackLevelParallel(b *testing.B) {
	var feedback Feedback
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			feedback.Level()
		}
	})
}

func BenchmarkV32LivePolicyParallel(b *testing.B) {
	var controller Controller
	var feedback Feedback
	now := time.Now()
	b.RunParallel(func(pb *testing.PB) {
		var n uint32
		sum := 0
		for pb.Next() {
			profile := controller.Next(now, n)
			cap := EffectivePaddingCap(96, feedback.Level())
			sum += SelectLivePadding(800, 1452, 65535, cap, profile, n)
			n += 31
		}
		if sum < 0 {
			b.Error("negative padding")
		}
	})
}
