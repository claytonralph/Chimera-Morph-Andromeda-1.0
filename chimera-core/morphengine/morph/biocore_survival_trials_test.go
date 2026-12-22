// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
)

func v89Fixture(t *testing.T) (*V89SurvivalTrial, V73Authority) {
	t.Helper()
	var net V75NetworkID
	net[0] = 42
	trial, err := NewV89SurvivalTrial(net, 3)
	if err != nil {
		t.Fatal(err)
	}
	return trial, V73Authority{OperatorApproved: true, Enabled: true, AuthorizedPeer: true, PathVerified: true}
}
func v89Step(i uint64, fault V89Fault) V89Step {
	s := V89Step{Sequence: i, ElapsedMillis: i * 1000, Fault: fault,
		OfferedBytes: 100000, LocalAcceptedBytes: 100000, PeerConfirmedBytes: 90000,
		LocalEvidenceVerified: true, PeerReceiptVerified: true}
	if fault == V89Outage || fault == V89SendError {
		s.PeerConfirmedBytes = 0
		s.PeerReceiptVerified = false
	}
	return s
}
func TestV89RecoveryRequiresIndependentPeerEvidence(t *testing.T) {
	trial, a := v89Fixture(t)
	for i := uint64(1); i <= 3; i++ {
		s, err := trial.Record(a, v89Step(i, V89NoFault))
		if err != nil {
			t.Fatal(err)
		}
		if i < 3 && s.State != V89Recovering {
			t.Fatalf("early success: %+v", s)
		}
	}
	if s := trial.Snapshot(); s.State != V89ObservedHealthy {
		t.Fatal(s)
	}
	fault := v89Step(4, V89Outage)
	fault.LocalAcceptedBytes = 100000 // local send success does NOT prove delivery
	if s, err := trial.Record(a, fault); err != nil || s.State != V89Degraded || s.PeerConfirmedBytes != 270000 {
		t.Fatalf("fault ignored: %+v %v", s, err)
	}
	for i := uint64(5); i <= 6; i++ {
		s, err := trial.Record(a, v89Step(i, V89NoFault))
		if err != nil || s.State != V89Recovering {
			t.Fatalf("early recovery: %+v %v", s, err)
		}
	}
	s, err := trial.Record(a, v89Step(7, V89NoFault))
	if err != nil || s.State != V89ObservedHealthy || s.CleanStreak != 3 || s.LiveAuthority != "none" {
		t.Fatalf("recovery: %+v %v", s, err)
	}
}
func TestV89FaultMatrixAndGuard(t *testing.T) {
	for _, f := range []V89Fault{V89PacketLoss, V89Outage, V89PMTUChange, V89Reordering, V89Roaming, V89SendError} {
		t.Run(string(rune('0'+f)), func(t *testing.T) {
			trial, a := v89Fixture(t)
			s, err := trial.Record(a, v89Step(1, f))
			if err != nil || s.State != V89Degraded || s.Faults != 1 || s.LiveAuthority != "none" {
				t.Fatalf("fault not classified: %+v %v", s, err)
			}
		})
	}
	trial, a := v89Fixture(t)
	a.GuardActive = true
	s, err := trial.Record(a, v89Step(1, V89NoFault))
	if err != nil || s.State != V89Degraded || s.Reason != "safety_guard_active" {
		t.Fatalf("guard bypass: %+v %v", s, err)
	}
}
func TestV89RejectsMalformedAndReplayWithoutMutation(t *testing.T) {
	changes := []func(*V89Step){
		func(s *V89Step) { s.Sequence = 0 }, func(s *V89Step) { s.LocalEvidenceVerified = false },
		func(s *V89Step) { s.Fault = 255 }, func(s *V89Step) { s.ElapsedMillis = V89MaxElapsedMillis + 1 },
		func(s *V89Step) { s.LocalAcceptedBytes = s.OfferedBytes + 1 },
		func(s *V89Step) { s.PeerConfirmedBytes = s.LocalAcceptedBytes + 1 },
		func(s *V89Step) { s.PeerReceiptVerified = false },
		func(s *V89Step) { s.OfferedBytes = V89MaxBytesPerStep + 1 },
		func(s *V89Step) { s.Fault = V89Outage },
	}
	for i, modify := range changes {
		trial, a := v89Fixture(t)
		bad := v89Step(1, V89NoFault)
		modify(&bad)
		if _, err := trial.Record(a, bad); err == nil {
			t.Fatalf("bad accepted case %d", i)
		}
		if s := trial.Snapshot(); s.Samples != 0 || s.LastSequence != 0 {
			t.Fatalf("mutation on bad case %d: %+v", i, s)
		}
	}
	trial, a := v89Fixture(t)
	first := v89Step(1, V89NoFault)
	if _, err := trial.Record(a, first); err != nil {
		t.Fatal(err)
	}
	if _, err := trial.Record(a, first); err == nil {
		t.Fatal("replayed sequence")
	}
	second := v89Step(2, V89NoFault)
	second.ElapsedMillis = 1000
	if _, err := trial.Record(a, second); err == nil {
		t.Fatal("nonmonotonic clock")
	}
	if s := trial.Snapshot(); s.Samples != 1 {
		t.Fatal(s)
	}
	second.ElapsedMillis = 2000
	if _, err := trial.Record(a, second); err != nil {
		t.Fatal("invalid attempt changed sequence", err)
	}
}
func TestV89StopAuthorityAndBoundedCapacity(t *testing.T) {
	trial, a := v89Fixture(t)
	for i := uint64(1); i <= uint64(V89MaxSteps); i++ {
		step := v89Step(i, V89NoFault)
		// max elapsed is one hour: compress the synthetic timeline
		step.ElapsedMillis = i * 500
		if _, err := trial.Record(a, step); err != nil {
			t.Fatal(i, err)
		}
	}
	step := v89Step(uint64(V89MaxSteps+1), V89NoFault)
	step.ElapsedMillis = 2100000
	if _, err := trial.Record(a, step); err == nil {
		t.Fatal("unbounded evidence admitted")
	}
	if s := trial.Snapshot(); s.Samples != V89MaxSteps || s.LiveAuthority != "none" {
		t.Fatal(s)
	}
	trial.Stop()
	if _, err := trial.Record(a, step); err == nil {
		t.Fatal("restarted stopped trial")
	}
	trial2, authorized := v89Fixture(t)
	authorized.AuthorizedPeer = false
	if s, err := trial2.Record(authorized, v89Step(1, V89NoFault)); err == nil || s.State != V89Stopped {
		t.Fatalf("authority revocation: %+v %v", s, err)
	}
	if _, err := trial2.Record(a, v89Step(2, V89NoFault)); err == nil {
		t.Fatal("unauthorized restoration")
	}
	if s := trial2.Stop(); s.State != V89Stopped || s.LiveAuthority != "none" {
		t.Fatal(s)
	}
}
func TestV89ConcurrentSnapshotAndEmergencyStop(t *testing.T) {
	trial, a := v89Fixture(t)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = trial.Snapshot(); _, _ = trial.Record(a, v89Step(1, V89NoFault)) }()
	}
	wg.Wait()
	trial.Stop()
	if s := trial.Snapshot(); s.State != V89Stopped || s.LiveAuthority != "none" {
		t.Fatal(s)
	}
}

func TestV89DoesNotMistakeTinyDeliveryForRecovery(t *testing.T) {
	trial, a := v89Fixture(t)
	for i := uint64(1); i <= 3; i++ {
		step := v89Step(i, V89NoFault)
		step.PeerConfirmedBytes = 1
		result, err := trial.Record(a, step)
		if err != nil || result.State != V89Degraded || result.CleanStreak != 0 {
			t.Fatalf("false recovery: %+v %v", result, err)
		}
	}
	for i := uint64(4); i <= 6; i++ {
		step := v89Step(i, V89NoFault)
		step.OfferedBytes, step.LocalAcceptedBytes, step.PeerConfirmedBytes = 999, 999, 999
		result, err := trial.Record(a, step)
		if err != nil || result.State != V89Degraded {
			t.Fatalf("tiny probes claimed recovery: %+v %v", result, err)
		}
	}
	for i := uint64(7); i <= 9; i++ {
		result, err := trial.Record(a, v89Step(i, V89NoFault))
		if err != nil {
			t.Fatal(err)
		}
		if i == 9 && result.State != V89ObservedHealthy {
			t.Fatal(result)
		}
	}
}
