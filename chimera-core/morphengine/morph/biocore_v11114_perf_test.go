// SPDX-License-Identifier: Apache-2.0

// V11.114: offline-only measurement of observational hot paths. No network I/O.
package chimeramorph

import (
	"testing"
	"time"
)

func BenchmarkV11114ObserverReceiveParallel(b *testing.B) {
	s, err := NewV1010RuntimeSensor()
	if err != nil {
		b.Fatal(err)
	}
	if err := s.Configure(true); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			s.ObserveValidatedReceiveBatch(1)
		}
	})
}

func BenchmarkV11114ObserverSendParallel(b *testing.B) {
	s, err := NewV1010RuntimeSensor()
	if err != nil {
		b.Fatal(err)
	}
	if err := s.Configure(true); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			s.ObserveVerifiedLocalSend(true)
		}
	})
}

func BenchmarkV11114SurvivalParallel(b *testing.B) {
	s, err := NewV102LiveSurvival()
	if err != nil {
		b.Fatal(err)
	}
	if err := s.Configure(true); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			s.ObserveLocal(V102LocalSendAccepted)
		}
	})
}

func BenchmarkV11114MemoryParallel(b *testing.B) {
	s, err := NewV103LiveMemory()
	if err != nil {
		b.Fatal(err)
	}
	if err := s.Configure(true); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			s.ObserveLocal(V102LocalSendAccepted)
		}
	})
}

func BenchmarkV11114CombinedObserversParallel(b *testing.B) {
	a, err := NewV1010RuntimeSensor()
	if err != nil {
		b.Fatal(err)
	}
	if err := a.Configure(true); err != nil {
		b.Fatal(err)
	}
	c, err := NewV102LiveSurvival()
	if err != nil {
		b.Fatal(err)
	}
	if err := c.Configure(true); err != nil {
		b.Fatal(err)
	}
	m, err := NewV103LiveMemory()
	if err != nil {
		b.Fatal(err)
	}
	if err := m.Configure(true); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			a.ObserveVerifiedLocalSend(true)
			c.ObserveLocal(V102LocalSendAccepted)
			m.ObserveLocal(V102LocalSendAccepted)
		}
	})
}

// Most packets only encounter a research journal that is already busy or
// rate-limited. Capacity checks must be cheap even when no worker launches.
func BenchmarkV11114ResearchRejectedParallel(b *testing.B) {
	var budget V1134Budget
	var journal V1125Journal
	now := time.Now()
	if journal.Reserve(now) == 0 {
		b.Fatal("cannot reserve journal")
	}
	noop := func(uint64) {}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			V1134Dispatch(&budget, &journal, now, noop)
		}
	})
}
