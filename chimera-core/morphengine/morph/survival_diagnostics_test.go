// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

type v102AllowVerifier struct{}

func (v102AllowVerifier) VerifyReceipt(_ string, _ uint64, id string, _ time.Time) bool {
	return id != "rejected"
}
func (v102AllowVerifier) VerifyExpiry(_ string, _ uint64, id string, _ time.Time) bool {
	return id != "rejected"
}

var v102T = time.Date(2026, 10, 30, 10, 0, 0, 0, time.UTC)

func v102E(peer string, epoch, seq uint64, kind V102Kind, proof string) V102Event {
	return V102Event{Peer: peer, Epoch: epoch, Sequence: seq, At: v102T.Add(time.Duration(seq) * time.Second), Kind: kind, ProbeID: proof}
}
func v102Must(t *testing.T, e *V102Engine, ev V102Event, want V102Classification) {
	t.Helper()
	a, err := e.Observe(ev)
	if err != nil {
		t.Fatalf("Observe %#v: %v", ev, err)
	}
	if a.Classification != want {
		t.Fatalf("got %s, want %s, event=%#v", a.Classification, want, ev)
	}
	if a.Authority != "read_only_no_transport_actuation" {
		t.Fatal("authority escalated")
	}
}

func TestV102ReceiveOnlyAlwaysAbstains(t *testing.T) {
	e := NewV102Engine(V102Config{})
	for i := uint64(1); i <= 10; i++ {
		v102Must(t, e, v102E("alice", 1, i, V102AuthenticatedIncoming, ""), V102ReceiveOnly)
	}
	v102Must(t, e, v102E("alice", 1, 11, V102LocalSendAccepted, ""), V102UnconfirmedSend)
}
func TestV102LocalWritesNeverImplyDelivery(t *testing.T) {
	e := NewV102Engine(V102Config{})
	for i := uint64(1); i <= 10; i++ {
		v102Must(t, e, v102E("p", 1, i, V102LocalSendAccepted, ""), V102UnconfirmedSend)
	}
}
func TestV102NoProductionVerifier(t *testing.T) {
	e := NewV102Engine(V102Config{})
	_, err := e.Observe(v102E("p", 1, 1, V102VerifiedRemoteReceipt, "1"))
	if !errors.Is(err, ErrV102NoVerifier) {
		t.Fatal(err)
	}
	_, ok := e.Read("p", v102T)
	if ok {
		t.Fatal("rejected evidence mutated state")
	}
}
func TestV102RefuseFabricatedProbe(t *testing.T) {
	e := NewV102Engine(V102Config{Verifier: v102AllowVerifier{}})
	_, err := e.Observe(v102E("p", 1, 1, V102VerifiedProbeExpired, "rejected"))
	if !errors.Is(err, ErrV102InvalidProof) {
		t.Fatal(err)
	}
}
func TestV102SuspectedLocalFailureNotReconnect(t *testing.T) {
	e := NewV102Engine(V102Config{})
	for i := uint64(1); i <= 2; i++ {
		v102Must(t, e, v102E("p", 1, i, V102LocalSendError, ""), V102Insufficient)
	}
	v102Must(t, e, v102E("p", 1, 3, V102LocalSendError, ""), V102SuspectedLocalFailure)
	v102Must(t, e, v102E("p", 1, 4, V102AuthenticatedIncoming, ""), V102SuspectedLocalFailure)
}
func TestV102SuspectedRemoteRequiresValidatedTimeout(t *testing.T) {
	e := NewV102Engine(V102Config{Verifier: v102AllowVerifier{}})
	for i := uint64(1); i <= 2; i++ {
		v102Must(t, e, v102E("p", 1, i, V102VerifiedProbeExpired, fmt.Sprint(i)), V102Insufficient)
	}
	v102Must(t, e, v102E("p", 1, 3, V102VerifiedProbeExpired, "3"), V102SuspectedDeliveryIssue)
	v102Must(t, e, v102E("p", 1, 4, V102AuthenticatedIncoming, ""), V102SuspectedDeliveryIssue)
	v102Must(t, e, v102E("p", 1, 5, V102VerifiedRemoteReceipt, "5"), V102Recovering)
	v102Must(t, e, v102E("p", 1, 6, V102VerifiedRemoteReceipt, "6"), V102Recovered)
	v102Must(t, e, v102E("p", 1, 7, V102VerifiedRemoteReceipt, "7"), V102Stable)
}
func TestV102LocalFailureRecoveryRequiresSendAndReceipt(t *testing.T) {
	e := NewV102Engine(V102Config{Verifier: v102AllowVerifier{}})
	for i := uint64(1); i <= 3; i++ {
		_, _ = e.Observe(v102E("p", 1, i, V102LocalSendError, ""))
	}
	v102Must(t, e, v102E("p", 1, 4, V102VerifiedRemoteReceipt, "r1"), V102Recovering)
	v102Must(t, e, v102E("p", 1, 5, V102VerifiedRemoteReceipt, "r2"), V102Recovering)
	v102Must(t, e, v102E("p", 1, 6, V102LocalSendAccepted, ""), V102SuspectedLocalFailure)
	v102Must(t, e, v102E("p", 1, 7, V102VerifiedRemoteReceipt, "r3"), V102Recovering)
	v102Must(t, e, v102E("p", 1, 8, V102VerifiedRemoteReceipt, "r4"), V102Recovered)
}
func TestV102ContradictionStickyAndReset(t *testing.T) {
	e := NewV102Engine(V102Config{Verifier: v102AllowVerifier{}})
	v102Must(t, e, v102E("p", 1, 1, V102VerifiedProbeExpired, "same"), V102Insufficient)
	v102Must(t, e, v102E("p", 1, 2, V102VerifiedRemoteReceipt, "same"), V102Contradictory)
	v102Must(t, e, v102E("p", 1, 3, V102VerifiedRemoteReceipt, "good"), V102Contradictory)
	if err := e.ResetPeer("p", 2); err != nil {
		t.Fatal(err)
	}
	v102Must(t, e, v102E("p", 2, 1, V102AuthenticatedIncoming, ""), V102ReceiveOnly)
	_, err := e.Observe(v102E("p", 1, 100, V102AuthenticatedIncoming, ""))
	if !errors.Is(err, ErrV102Epoch) {
		t.Fatal(err)
	}
}
func TestV102DuplicateAndOutOfOrderFailClosed(t *testing.T) {
	e := NewV102Engine(V102Config{Verifier: v102AllowVerifier{}})
	v102Must(t, e, v102E("p", 1, 1, V102VerifiedRemoteReceipt, "1"), V102Insufficient)
	_, err := e.Observe(v102E("p", 1, 2, V102VerifiedRemoteReceipt, "1"))
	if !errors.Is(err, ErrV102Replay) {
		t.Fatal(err)
	}
	_, err = e.Observe(v102E("p", 1, 1, V102VerifiedRemoteReceipt, "2"))
	if !errors.Is(err, ErrV102Order) {
		t.Fatal(err)
	}
	a, _ := e.Read("p", v102T.Add(4*time.Second))
	if a.LastSequence != 1 || a.VerifiedReceiptStreak != 1 {
		t.Fatalf("replay mutated: %#v", a)
	}
}
func TestV102NoCrossPeerEvidence(t *testing.T) {
	e := NewV102Engine(V102Config{Verifier: v102AllowVerifier{}})
	for i := uint64(1); i <= 3; i++ {
		_, _ = e.Observe(v102E("alice", 1, i, V102VerifiedProbeExpired, fmt.Sprint(i)))
	}
	v102Must(t, e, v102E("bob", 1, 1, V102AuthenticatedIncoming, ""), V102ReceiveOnly)
	a, _ := e.Read("alice", v102T.Add(4*time.Second))
	if a.Classification != V102SuspectedDeliveryIssue {
		t.Fatal(a)
	}
}
func TestV102StalenessDoesNotInventOutage(t *testing.T) {
	e := NewV102Engine(V102Config{Verifier: v102AllowVerifier{}, StaleAfter: 10 * time.Second})
	v102Must(t, e, v102E("p", 1, 1, V102VerifiedRemoteReceipt, "r1"), V102Insufficient)
	v102Must(t, e, v102E("p", 1, 2, V102VerifiedRemoteReceipt, "r2"), V102Stable)
	a, _ := e.Read("p", v102T.Add(13*time.Second))
	if a.Classification != V102Stale || a.SuspectedDelivery {
		t.Fatal(a)
	}
}
func TestV102InvalidInputsAndPeerBound(t *testing.T) {
	e := NewV102Engine(V102Config{MaxPeers: 1, Verifier: v102AllowVerifier{}})
	bad := v102E("p", 1, 1, V102VerifiedRemoteReceipt, "")
	_, err := e.Observe(bad)
	if !errors.Is(err, ErrV102InvalidEvent) {
		t.Fatal(err)
	}
	v102Must(t, e, v102E("p", 1, 1, V102AuthenticatedIncoming, ""), V102ReceiveOnly)
	_, err = e.Observe(v102E("p2", 1, 1, V102AuthenticatedIncoming, ""))
	if !errors.Is(err, ErrV102PeerLimit) {
		t.Fatal(err)
	}
	_, err = e.Observe(v102E("p", 1, 2, V102Kind("fake"), ""))
	if !errors.Is(err, ErrV102InvalidEvent) {
		t.Fatal(err)
	}
	if err = e.ResetPeer("p", 1); !errors.Is(err, ErrV102Epoch) {
		t.Fatal(err)
	}
}
func TestV102BoundedProofHistory(t *testing.T) {
	e := NewV102Engine(V102Config{Verifier: v102AllowVerifier{}, RecentProofs: 4})
	for i := uint64(1); i <= 200; i++ {
		_, err := e.Observe(v102E("p", 1, i, V102VerifiedRemoteReceipt, fmt.Sprint(i)))
		if err != nil {
			t.Fatal(err)
		}
	}
	e.mu.Lock()
	n := len(e.peers["p"].proofs)
	order := len(e.peers["p"].proofOrder)
	e.mu.Unlock()
	if n > 4 || order > 4 {
		t.Fatalf("proof retention grew: %d/%d", n, order)
	}
}
func TestV102ConcurrentPeersRaceSafe(t *testing.T) {
	e := NewV102Engine(V102Config{MaxPeers: 16, Verifier: v102AllowVerifier{}})
	var wg sync.WaitGroup
	for peer := 0; peer < 8; peer++ {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			name := fmt.Sprint("peer", p)
			for i := uint64(1); i <= 150; i++ {
				ev := v102E(name, 1, i, V102AuthenticatedIncoming, "")
				if i%7 == 0 {
					ev.Kind = V102LocalSendAccepted
				}
				if _, err := e.Observe(ev); err != nil {
					t.Errorf("%s: %v", name, err)
				}
				e.Read(name, ev.At)
			}
		}(peer)
	}
	wg.Wait()
}
func TestV102TrustedVerifierCannotClaimReceiptByDefault(t *testing.T) {
	// No permissive verifier is constructed by default, even if arbitrary
	// callers provide matching probe names and locally accepted packets.
	e := NewV102Engine(V102Config{})
	v102Must(t, e, v102E("p", 1, 1, V102LocalSendAccepted, ""), V102UnconfirmedSend)
	_, err := e.Observe(v102E("p", 1, 2, V102VerifiedRemoteReceipt, "forged"))
	if !errors.Is(err, ErrV102NoVerifier) {
		t.Fatal(err)
	}
	a, _ := e.Read("p", v102T.Add(3*time.Second))
	if a.Classification != V102UnconfirmedSend {
		t.Fatal(a)
	}
}

func TestV102DelayedReceiptCannotEraseLocalErrorStreak(t *testing.T) {
	e := NewV102Engine(V102Config{Verifier: v102AllowVerifier{}})
	v102Must(t, e, v102E("p", 1, 1, V102LocalSendError, ""), V102Insufficient)
	v102Must(t, e, v102E("p", 1, 2, V102LocalSendError, ""), V102Insufficient)
	v102Must(t, e, v102E("p", 1, 3, V102VerifiedRemoteReceipt, "r1"), V102Insufficient)
	a, err := e.Observe(v102E("p", 1, 4, V102LocalSendError, ""))
	if err != nil || !a.SuspectedLocal || a.LocalErrorStreak != 3 {
		t.Fatal(a, err)
	}
}
func TestV102InterruptedRemoteRecoveryMustRestart(t *testing.T) {
	e := NewV102Engine(V102Config{Verifier: v102AllowVerifier{}})
	for i := uint64(1); i <= 3; i++ {
		_, _ = e.Observe(v102E("p", 1, i, V102VerifiedProbeExpired, fmt.Sprint(i)))
	}
	v102Must(t, e, v102E("p", 1, 4, V102VerifiedRemoteReceipt, "r1"), V102Recovering)
	v102Must(t, e, v102E("p", 1, 5, V102VerifiedProbeExpired, "4"), V102SuspectedDeliveryIssue)
	v102Must(t, e, v102E("p", 1, 6, V102VerifiedRemoteReceipt, "r2"), V102Recovering)
	v102Must(t, e, v102E("p", 1, 7, V102VerifiedRemoteReceipt, "r3"), V102Recovered)
}
func TestV102InterruptedLocalRecoveryMustRestart(t *testing.T) {
	e := NewV102Engine(V102Config{Verifier: v102AllowVerifier{}})
	for i := uint64(1); i <= 3; i++ {
		_, _ = e.Observe(v102E("p", 1, i, V102LocalSendError, ""))
	}
	v102Must(t, e, v102E("p", 1, 4, V102LocalSendAccepted, ""), V102SuspectedLocalFailure)
	v102Must(t, e, v102E("p", 1, 5, V102VerifiedRemoteReceipt, "r1"), V102Recovering)
	v102Must(t, e, v102E("p", 1, 6, V102LocalSendError, ""), V102SuspectedLocalFailure)
	v102Must(t, e, v102E("p", 1, 7, V102VerifiedRemoteReceipt, "r2"), V102Recovering)
	v102Must(t, e, v102E("p", 1, 8, V102LocalSendAccepted, ""), V102SuspectedLocalFailure)
	v102Must(t, e, v102E("p", 1, 9, V102VerifiedRemoteReceipt, "r3"), V102Recovering)
	v102Must(t, e, v102E("p", 1, 10, V102VerifiedRemoteReceipt, "r4"), V102Recovered)
}

func TestV102RecoveringEvidenceGoesStale(t *testing.T) {
	e := NewV102Engine(V102Config{Verifier: v102AllowVerifier{}, StaleAfter: 8 * time.Second})
	for i := uint64(1); i <= 3; i++ {
		_, err := e.Observe(v102E("p", 1, i, V102VerifiedProbeExpired, fmt.Sprint(i)))
		if err != nil {
			t.Fatal(err)
		}
	}
	v102Must(t, e, v102E("p", 1, 4, V102VerifiedRemoteReceipt, "r1"), V102Recovering)
	a, ok := e.Read("p", v102T.Add(15*time.Second))
	if !ok || a.Classification != V102Stale || !a.SuspectedDelivery {
		t.Fatalf("stale incomplete recovery must not be healthy: %#v", a)
	}
}

func TestV102LocalRecoveryNeedsTwoReceiptsAfterAcceptedWrite(t *testing.T) {
	e := NewV102Engine(V102Config{Verifier: v102AllowVerifier{}})
	for i := uint64(1); i <= 3; i++ {
		_, err := e.Observe(v102E("p", 1, i, V102LocalSendError, ""))
		if err != nil {
			t.Fatal(err)
		}
	}
	v102Must(t, e, v102E("p", 1, 4, V102VerifiedRemoteReceipt, "old1"), V102Recovering)
	v102Must(t, e, v102E("p", 1, 5, V102VerifiedRemoteReceipt, "old2"), V102Recovering)
	v102Must(t, e, v102E("p", 1, 6, V102LocalSendAccepted, ""), V102SuspectedLocalFailure)
	v102Must(t, e, v102E("p", 1, 7, V102VerifiedRemoteReceipt, "new1"), V102Recovering)
	v102Must(t, e, v102E("p", 1, 8, V102VerifiedRemoteReceipt, "new2"), V102Recovered)
}
