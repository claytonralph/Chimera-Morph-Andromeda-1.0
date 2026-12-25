// SPDX-License-Identifier: Apache-2.0

package dataplaneengine

import (
	"encoding/binary"
	"errors"
	"syscall"
	"testing"
	"time"

	morph "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine/morph"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/peerstate"
)

func TestAuthenticatedIPBoundsAndSource(t *testing.T) {
	v4 := make([]byte, 50)
	v4[0] = 0x45
	binary.BigEndian.PutUint16(v4[2:4], 26)
	copy(v4[12:16], []byte{10, 9, 8, 7})
	got := InspectAuthenticatedIP(v4)
	if !got.Valid || got.Version != 4 || len(got.Payload) != 26 || len(got.Source) != 4 || got.Source[0] != 10 {
		t.Fatalf("v4 %+v", got)
	}
	v6 := make([]byte, 70)
	v6[0] = 0x60
	binary.BigEndian.PutUint16(v6[4:6], 5)
	v6[8] = 0xfc
	got = InspectAuthenticatedIP(v6)
	if !got.Valid || got.Version != 6 || len(got.Payload) != 45 || len(got.Source) != 16 || got.Source[0] != 0xfc {
		t.Fatalf("v6 %+v", got)
	}
	for _, b := range [][]byte{nil, {1}, {0x45}, {0x60}, {0x70}, {0x45, 0, 0, 100}, append([]byte{0x60}, make([]byte, 38)...)} {
		if InspectAuthenticatedIP(b).Valid {
			t.Fatalf("invalid accepted %x", b)
		}
	}
}
func TestOutboundKeepaliveAndGuard(t *testing.T) {
	cfg := new(morph.DeviceConfig)
	cfg.Enabled.Store(true)
	cfg.TimingEnabled.Store(true)
	peer := new(morph.PeerRuntime)
	b := NewOutboundBatch()
	b.Add(true, 0, 80, 0)
	plan := PlanOutbound(b, cfg, peer, time.Now(), time.Now(), func() uint32 { return 0 })
	if plan.Paced {
		t.Fatal("paced keepalive")
	}
	b = NewOutboundBatch()
	b.Add(false, 50, 100, 20)
	plan = PlanOutbound(b, cfg, peer, time.Now(), time.Now(), func() uint32 { return 0 })
	if !plan.Paced {
		t.Fatal("missed data pacing")
	}
	calls := 0
	plan.ApplyPacing(cfg, peer, func() bool { return false }, func(time.Duration) { calls++ })
	if calls != 0 {
		t.Fatal("slept stopped peer")
	}
	var s peerstate.State
	o := plan.ObserveSubmission(cfg, peer, &s, Submission{Submitted: true, PacketCount: 1}, false, nil)
	if !o.CountAccepted || s.InnerSendBatches.Load() != 1 {
		t.Fatal("local acceptance not accounted")
	}
	sizeErr := errors.Join(errors.New("socket"), syscall.EMSGSIZE)
	o = plan.ObserveSubmission(cfg, peer, &s, Submission{Err: sizeErr, PacketCount: 1, FirstUnsent: 0, IndexedError: false}, false, nil)
	if o.PathLearn {
		t.Fatal("unindexed error learned PMTU")
	}
}
