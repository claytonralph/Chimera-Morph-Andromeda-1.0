// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package dataplaneengine

import (
	"errors"
	morph "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine/morph"
	goruntime "runtime"
	"sync/atomic"
	"testing"
	"time"
)

func TestNeutralPacketRuntimeObservations(t *testing.T) {
	cfg := new(morph.DeviceConfig)
	cfg.V93LiveObserver.Store(true)
	cfg.V102LiveSurvival.Store(true)
	cfg.V103LiveMemory.Store(true)
	var running atomic.Bool
	running.Store(true)
	owner, err := NewPacketRuntime[uint64](cfg, true, true, running.Load)
	if err != nil {
		t.Fatal(err)
	}
	batch := NewOutboundBatch()
	batch.Add(false, 64, 96, 0)
	if cb := owner.BeforeSend(0, batch, 1); cb != nil {
		t.Fatal("zero peer accepted")
	}
	owner.ObservePeerReceive(0, 1)
	owner.ObserveEndpoint(0, "", "192.0.2.1:51820")
	if owner.PeerCount() != 0 {
		t.Fatal("invalid peer created")
	}
	cb := owner.BeforeSend(1, batch, 1)
	if cb == nil {
		t.Fatal("missing send callback")
	}
	cb(nil)
	cb = owner.BeforeSend(1, batch, 1)
	if cb == nil {
		t.Fatal("missing failure callback")
	}
	cb(errors.New("test local submission"))
	owner.ObservePeerReceive(1, 2)
	owner.ObserveEndpoint(1, "192.0.2.1:51820", "192.0.2.1:51820")
	owner.ObserveEndpoint(1, "192.0.2.1:51820", "192.0.2.1:51821")
	owner.ObserveEndpoint(2, "", "192.0.2.2:51820")
	owner.ObserveTransportHandshake(1)
	if owner.DecideTransportRetry(1, 1, 3) || !owner.DecideTransportRetry(1, 4, 3) {
		t.Fatal("retry boundary changed")
	}
	evidence := owner.Evidence()
	if evidence.LocalSendBatches != 2 || evidence.LocalSendFailures != 1 || evidence.AuthenticatedPeerPackets != 2 || evidence.MobilityObservedPeers != 2 || evidence.MobilityEndpointChanges != 1 || evidence.TransportHandshakes != 1 || evidence.TransportRetries != 1 || evidence.TransportExhausted != 1 {
		t.Fatalf("unexpected evidence %+v", evidence)
	}
	other := owner.PeerRuntime(2)
	if other == nil || other.V102.Read().Sequence != 0 || other.V103.Read().Samples != 0 {
		t.Fatal("peer evidence crossed boundary")
	}
	if d, p, b := owner.PaddingCounters(); d != 0 || p != 0 || b != 0 {
		t.Fatal("observer activated padding")
	}
	late := owner.BeforeSend(1, batch, 1)
	if late == nil {
		t.Fatal("missing late callback")
	}
	running.Store(false)
	before := owner.Evidence()
	late(nil)
	owner.ObservePeerReceive(1, 100)
	owner.ObserveEndpoint(1, "", "192.0.2.1:51822")
	owner.ObserveTransportHandshake(1)
	owner.DecideTransportRetry(1, 1, 3)
	if owner.BeforeSend(3, batch, 1) != nil || owner.PeerRuntime(3) != nil || owner.Evidence() != before {
		t.Fatal("closed owner accepted late callback")
	}
}

func TestNeutralPacketRuntimeDisabled(t *testing.T) {
	cfg := new(morph.DeviceConfig)
	if _, err := NewPacketRuntime[uint64](nil, false, false, func() bool { return true }); err == nil {
		t.Fatal("nil configuration accepted")
	}
	if _, err := NewPacketRuntime[uint64](cfg, false, false, nil); err == nil {
		t.Fatal("nil running callback accepted")
	}
	owner, err := NewPacketRuntime[uint64](cfg, false, false, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	batch := NewOutboundBatch()
	batch.Add(false, 64, 96, 0)
	if owner.BeforeSend(1, batch, 1) != nil {
		t.Fatal("disabled observer activated")
	}
	owner.ObservePeerReceive(1, 1)
	owner.ObserveEndpoint(1, "", "192.0.2.1:51820")
	owner.ObserveTransportHandshake(1)
	if owner.DecideTransportRetry(1, 3, 3) || !owner.DecideTransportRetry(1, 4, 3) {
		t.Fatal("disabled retry behaviour changed")
	}
	if owner.PeerCount() != 0 || owner.Evidence().AuthenticatedPeerPackets != 0 || owner.Evidence().MobilityObservedPeers != 0 || owner.Evidence().TransportHandshakes != 0 {
		t.Fatal("disabled features recorded activity")
	}
}

// A backend hangs cleanup work on objects its peers own, and that work points
// back at the whole device. A closed session must not keep its peers listed, or
// neither is ever freed.
func TestReleasedRuntimeLetsThePeerGo(t *testing.T) {
	type peer struct {
		owner *PacketRuntime[*peer]
		queue *[1 << 16]byte
	}
	freed := make(chan struct{})
	func() {
		runtime, err := NewPacketRuntime[*peer](&morph.DeviceConfig{}, true, true, func() bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		p := &peer{owner: runtime, queue: new([1 << 16]byte)}
		goruntime.SetFinalizer(p.queue, func(*[1 << 16]byte) { _ = runtime.PeerCount(); close(freed) })
		runtime.ObserveEndpoint(p, "192.0.2.1:51820", "192.0.2.1:51820")
		if runtime.PeerRuntime(p) == nil || runtime.PeerCount() != 1 {
			t.Fatal("peer not listed")
		}
		runtime.Release()
	}()
	for range 100 {
		goruntime.GC()
		select {
		case <-freed:
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Fatal("the peer of a closed session is still held")
}
