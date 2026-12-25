// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
)

func TestV111SensorSequences(t *testing.T) {
	s, err := NewV1010RuntimeSensor()
	if err != nil {
		t.Fatal(err)
	}
	initial := s.Snapshot()
	if err = s.Configure(true); err != nil {
		t.Fatal(err)
	}
	enabled := s.Snapshot()
	if enabled.Epoch <= initial.Epoch {
		t.Fatalf("epoch transition: %+v / %+v", initial, enabled)
	}
	s.ObserveValidatedReceiveBatch(1)
	observed := s.Snapshot()
	if observed.Sequence <= enabled.Sequence {
		t.Fatalf("observer sequence did not advance: %+v", observed)
	}
	if err = s.Configure(false); err != nil {
		t.Fatal(err)
	}
	if disabled := s.Snapshot(); disabled.Epoch <= observed.Epoch {
		t.Fatal("disable didn't advance epoch")
	}

	survival, err := NewV102LiveSurvival()
	if err != nil {
		t.Fatal(err)
	}
	if err = survival.Configure(true); err != nil {
		t.Fatal(err)
	}
	before := survival.Read()
	survival.ObserveLocal(V102AuthenticatedIncoming)
	after := survival.Read()
	if after.Sequence <= before.Sequence {
		t.Fatalf("survival event not reflected: %+v / %+v", before, after)
	}
	if err = survival.Configure(false); err != nil {
		t.Fatal(err)
	}
	if disabled := survival.Read(); disabled.Epoch <= after.Epoch {
		t.Fatal("survival disable didn't advance epoch")
	}

	memory, err := NewV103LiveMemory()
	if err != nil {
		t.Fatal(err)
	}
	if err = memory.Configure(true); err != nil {
		t.Fatal(err)
	}
	beforeMemory := memory.Read()
	memory.ObserveLocal(V102AuthenticatedIncoming)
	afterMemory := memory.Read()
	if afterMemory.Revision <= beforeMemory.Revision {
		t.Fatalf("incoming not versioned: %+v / %+v", beforeMemory, afterMemory)
	}
	memory.ObserveLocal(V102LocalSendAccepted)
	afterSend := memory.Read()
	if afterSend.Revision <= afterMemory.Revision {
		t.Fatalf("send record not versioned: %+v / %+v", afterMemory, afterSend)
	}
	if err = memory.Configure(false); err != nil {
		t.Fatal(err)
	}
	if disabled := memory.Read(); disabled.Revision <= afterSend.Revision {
		t.Fatal("memory disable didn't advance revision")
	}
}
