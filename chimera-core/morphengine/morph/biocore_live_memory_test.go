// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

func TestV103MemoryLocalEvidenceOnly(t *testing.T) {
	m, err := NewV103LiveMemory()
	if err != nil {
		t.Fatal(err)
	}
	if m.Read().Active {
		t.Fatal("default on")
	}
	if err := m.Configure(true); err != nil {
		t.Fatal(err)
	}
	m.started = time.Now().Add(-60 * time.Second)
	start := m.started
	m.observeAt(V102AuthenticatedIncoming, start.Add(2*time.Second))
	if !m.Read().InboundSeen {
		t.Fatal("missing incoming")
	}
	if got := m.Read(); got.Samples != 0 || got.RemoteDeliveryVerified || got.Trend != "authenticated_incoming_only" {
		t.Fatalf("promoted incoming: %+v", got)
	}
	for i := 0; i < 3; i++ {
		m.observeAt(V102LocalSendError, start.Add(time.Duration(11*i+3)*time.Second))
	}
	got := m.Read()
	if got.LocalErrors != 3 || got.Trend != "repeated_local_send_errors" || got.StudyRecords != 0 || got.RemoteDeliveryVerified || got.Authority != "none" {
		t.Fatalf("bad classification: %+v", got)
	}
	m.observeAt(V102VerifiedRemoteReceipt, start.Add(37*time.Second))
	if m.Read().Samples != 3 {
		t.Fatal("accepted untrusted proof")
	}
	if err := m.Configure(false); err != nil {
		t.Fatal(err)
	}
	if got := m.Read(); got.Active || got.Samples != 0 {
		t.Fatalf("leaked disabled history: %+v", got)
	}
	if err := m.Configure(true); err != nil {
		t.Fatal(err)
	}
	if got := m.Read(); got.Samples != 0 || got.StudyRecords != 0 {
		t.Fatalf("revived epoch: %+v", got)
	}
}

func TestV103BoundedAndSampled(t *testing.T) {
	m, _ := NewV103LiveMemory()
	_ = m.Configure(true)
	m.started = time.Now().Add(-30 * time.Minute)
	start := m.started
	for i := 0; i < 1000; i++ {
		m.observeAt(V102LocalSendAccepted, start.Add(time.Duration(i)*time.Millisecond))
	}
	if got := m.Read(); got.Samples != 1 {
		t.Fatalf("not sampled: %+v", got)
	}
	for i := 1; i <= 100; i++ {
		m.observeAt(V102LocalSendAccepted, start.Add(time.Duration(i*11)*time.Second))
	}
	if got := m.Read(); got.Samples > V75MaxEventsPerNetwork {
		t.Fatal("unbounded")
	}
}

func TestV103ConcurrentToggleAndObserve(t *testing.T) {
	m, _ := NewV103LiveMemory()
	_ = m.Configure(true)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 250; j++ {
				m.ObserveLocal(V102LocalSendError)
				_ = m.Read()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = m.Configure(false)
			_ = m.Configure(true)
		}
	}()
	wg.Wait()
	if got := m.Read(); got.RemoteDeliveryVerified || got.Authority != "none" {
		t.Fatal("authority invented")
	}
}
