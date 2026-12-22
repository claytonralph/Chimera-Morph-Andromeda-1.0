// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func v932TestFixture(t *testing.T) (*V93Hub, *V932Fusion, *time.Time) {
	t.Helper()
	hub, now := v93TestHub(t)
	fusion, err := NewV932Fusion(hub)
	if err != nil {
		t.Fatal(err)
	}
	return hub, fusion, now
}
func v932Must(t *testing.T, f *V932Fusion) V932Assessment {
	t.Helper()
	result, err := f.Evaluate()
	if err != nil {
		t.Fatal(err)
	}
	return result
}
func TestV932UntrustedHintsCannotEstablishConnectivityOrOverrideSafety(t *testing.T) {
	hub, f, _ := v932TestFixture(t)
	for i := uint64(1); i <= 100; i++ {
		_ = hub.ObserveNetworkHint(v93Input(V93NetworkSizeHint, i))
	}
	a := v932Must(t, f)
	if a.Disposition != V932Insufficient || a.UntrustedHints != V93MaxNetworkHintsPerWindow || a.PeerClaimPresent || a.LocalAccepted {
		t.Fatalf("network hints promoted: %+v", a)
	}
	if err := hub.ObserveLocal(V93Guard, v93Input(V93SafetyTrip, 1)); err != nil {
		t.Fatal(err)
	}
	a = v932Must(t, f)
	if a.Disposition != V932Caution || a.Safety != V932SafetyTripped {
		t.Fatal(a)
	}
}
func TestV932LocalSendAcceptanceDoesNotProvePeerReceipt(t *testing.T) {
	h, f, _ := v932TestFixture(t)
	if err := h.ObserveLocal(V93Socket, v93Input(V93SendAccepted, 1)); err != nil {
		t.Fatal(err)
	}
	a := v932Must(t, f)
	if a.Disposition != V932LocalReporting || a.PeerClaimPresent || !a.LocalAccepted {
		t.Fatal(a)
	}
}

func TestV932DifferentMonitorSafetyReportsMarkDisagreement(t *testing.T) {
	h, f, now := v932TestFixture(t)
	if err := h.ObserveLocal(V93Guard, v93Input(V93SafetyTrip, 1)); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Second)
	if err := h.ObserveLocal(V93Feedback, v93Input(V93SafetyRecovered, 1)); err != nil {
		t.Fatal(err)
	}
	a := v932Must(t, f)
	if a.Disposition != V932Disagreement || !a.SafetyDisagreement || a.Safety != V932SafetyTripped {
		t.Fatal(a)
	}
	*now = now.Add(4 * time.Second)
	if err := h.ObserveLocal(V93Guard, v93Input(V93SafetyRecovered, 2)); err != nil {
		t.Fatal(err)
	}
	a = v932Must(t, f)
	if a.SafetyDisagreement || a.Safety != V932SafetyRecovered {
		t.Fatal(a)
	}
}
func TestV932ExpiryAndClockRewindAreFailClosed(t *testing.T) {
	h, f, now := v932TestFixture(t)
	_ = h.ObserveLocal(V93Socket, v93Input(V93SendAccepted, 1))
	*now = now.Add(V93Freshness + time.Second)
	a := v932Must(t, f)
	if a.Disposition != V932Insufficient || a.RecentEvents != 0 {
		t.Fatal(a)
	}
	*now = now.Add(-2 * V93Freshness)
	if _, err := f.Evaluate(); !errors.Is(err, ErrV93Clock) {
		t.Fatal(err)
	}
}
func TestV932SizeErrorIsCautionNotVerifiedMTUOrAttack(t *testing.T) {
	h, f, _ := v932TestFixture(t)
	_ = h.ObserveLocal(V93Socket, v93Input(V93SizeError, 1))
	a := v932Must(t, f)
	if !a.SizeConcern || a.Disposition != V932Caution || a.PeerClaimPresent {
		t.Fatal(a)
	}
	_ = h.ObserveLocal(V93Socket, v93Input(V93SendAccepted, 2))
	a = v932Must(t, f)
	if a.Disposition != V932LocalReporting || a.LocalError {
		t.Fatal(a)
	}
}
func TestV932WrongSourceAndNilRejected(t *testing.T) {
	if _, err := NewV932Fusion(nil); !errors.Is(err, ErrV932Invalid) {
		t.Fatal(err)
	}
	var zero *V932Fusion
	if _, err := zero.Evaluate(); !errors.Is(err, ErrV932Invalid) {
		t.Fatal(err)
	}
	h, f, _ := v932TestFixture(t)
	if err := h.ObserveLocal(V93PeerFeedback, v93Input(V93PeerDeliveryClaim, 1)); !errors.Is(err, ErrV93Invalid) {
		t.Fatal(err)
	}
	if v932Must(t, f).Disposition != V932Insufficient {
		t.Fatal("claimed peer ingress")
	}
}
func TestV932ConcurrentReadWithLocalCollectors(t *testing.T) {
	h, err := NewV93Hub(v93Scope())
	if err != nil {
		t.Fatal(err)
	}
	f, _ := NewV932Fusion(h)
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := uint64(1); i <= 200; i++ {
				if g%2 == 0 {
					_ = h.ObserveLocal(V93Socket, v93Input(V93SendAccepted, i))
				} else {
					_, _ = f.Evaluate()
				}
			}
		}(g)
	}
	wg.Wait()
	if _, err := f.Evaluate(); err != nil {
		t.Fatal(err)
	}
}
func FuzzV932NeverPromotesNetworkHint(f *testing.F) {
	f.Add(uint64(1), uint64(0))
	f.Add(uint64(10), uint64(200))
	f.Fuzz(func(t *testing.T, seq, val uint64) {
		h, e, _ := v932TestFixture(t)
		_ = h.ObserveNetworkHint(V93Input{Scope: h.scope, Sequence: seq, Signal: V93NetworkSizeHint, Value: val})
		a := v932Must(t, e)
		if a.PeerClaimPresent || a.LocalAccepted || a.Disposition != V932Insufficient {
			t.Fatal(a)
		}
	})
}
