// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	"testing"
)

func TestTransportControlRetryBoundaryAndHandshake(t *testing.T) {
	w, err := newCoreTun(newFakeTUN(nil), Config{Interface: InterfaceConfig{InterfaceConfig: ProfileInterface{ChimeraMorph: true, ChimeraTransportControl: true}}})
	if err != nil {
		t.Fatal(err)
	}
	a, b := new(awgdevice.Peer), new(awgdevice.Peer)
	if w.decideTransportRetry(a, 0, 3) || w.decideTransportRetry(a, 3, 3) || !w.decideTransportRetry(a, 4, 3) {
		t.Fatal("retry boundary changed")
	}
	w.observeTransportHandshake(b)
	e := w.runtimeEvidence()
	if e.TransportRetries != 2 || e.TransportExhausted != 1 || e.TransportHandshakes != 1 {
		t.Fatalf("%+v", e)
	}
	if w.packetRuntime.PeerCount() != 2 || w.packetRuntime.PeerRuntime(a) == w.packetRuntime.PeerRuntime(b) {
		t.Fatal("peer adaptation state not isolated")
	}
	w.closed.Store(true)
	w.observeTransportHandshake(a)
	w.decideTransportRetry(a, 0, 3)
	if w.runtimeEvidence().TransportHandshakes != 1 || w.runtimeEvidence().TransportRetries != 2 {
		t.Fatal("late callback mutated closed runtime")
	}
	plain, err := newCoreTun(newFakeTUN(nil), Config{})
	if err != nil {
		t.Fatal(err)
	}
	if plain.decideTransportRetry(a, 3, 3) || !plain.decideTransportRetry(a, 4, 3) {
		t.Fatal("compatibility retry boundary changed")
	}
	plain.observeTransportHandshake(a)
	if e := plain.runtimeEvidence(); e.TransportRetries != 0 || e.TransportHandshakes != 0 || e.TransportExhausted != 0 {
		t.Fatalf("disabled callbacks collected evidence: %+v", e)
	}
}
