// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"testing"

	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

type fakeTUN struct {
	readPacket []byte
	written    int
	closed     bool
	events     chan awgtun.Event
}

func newFakeTUN(packet []byte) *fakeTUN {
	return &fakeTUN{readPacket: packet, events: make(chan awgtun.Event, 1)}
}
func (f *fakeTUN) File() *os.File              { return nil }
func (f *fakeTUN) MTU() (int, error)           { return 1420, nil }
func (f *fakeTUN) Name() (string, error)       { return "fake0", nil }
func (f *fakeTUN) Events() <-chan awgtun.Event { return f.events }
func (f *fakeTUN) BatchSize() int              { return 1 }
func (f *fakeTUN) Close() error                { f.closed = true; return nil }
func (f *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(f.readPacket) == 0 {
		return 0, nil
	}
	copy(bufs[0][offset:], f.readPacket)
	sizes[0] = len(f.readPacket)
	f.readPacket = nil
	return 1, nil
}
func (f *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	f.written += len(bufs)
	if runtime.GOOS == "linux" {
		n := 0
		for _, b := range bufs {
			n += len(b) - offset
		}
		return n, nil
	}
	return len(bufs), nil
}

func ipv4Packet() []byte {
	p := make([]byte, 20)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8] = 64
	p[9] = 17
	p[12], p[15] = 10, 1
	p[16], p[19] = 10, 2
	return p
}

func TestCoreTunOutboundBatchPassesThrough(t *testing.T) {
	base := newFakeTUN(ipv4Packet())
	wrapped, err := newCoreTun(base, Config{})
	if err != nil {
		t.Fatal(err)
	}
	bufs := [][]byte{make([]byte, 1500)}
	sizes := make([]int, 1)
	n, err := wrapped.Read(bufs, sizes, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || wrapped.outboundPackets.Load() != 1 {
		t.Fatalf("unexpected read result n=%d packets=%d", n, wrapped.outboundPackets.Load())
	}
	_ = wrapped.Close()
	if !base.closed {
		t.Fatal("underlying TUN was not closed")
	}
}

func TestCoreTunRejectsMalformedAuthenticatedInboundPacket(t *testing.T) {
	base := newFakeTUN(nil)
	wrapped, err := newCoreTun(base, Config{})
	if err != nil {
		t.Fatal(err)
	}
	n, err := wrapped.Write([][]byte{{0x45, 0x00, 0x00}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("malformed packet should be consumed and dropped, got n=%d", n)
	}
	if base.written != 0 {
		t.Fatal("malformed packet reached operating-system TUN")
	}
	if wrapped.droppedPackets.Load() != 1 {
		t.Fatalf("expected one drop, got %d", wrapped.droppedPackets.Load())
	}
}

func TestCoreTunForwardsValidAuthenticatedInboundPacket(t *testing.T) {
	base := newFakeTUN(nil)
	wrapped, err := newCoreTun(base, Config{})
	if err != nil {
		t.Fatal(err)
	}
	packet := ipv4Packet()
	n, err := wrapped.Write([][]byte{packet}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || base.written != 1 {
		t.Fatalf("valid packet not forwarded: n=%d writes=%d", n, base.written)
	}
	if wrapped.inboundPackets.Load() != 1 {
		t.Fatalf("expected one inbound packet, got %d", wrapped.inboundPackets.Load())
	}
}

func TestNativeWriteUnitsAndPartialFailures(t *testing.T) {
	failure := errors.New("native failure")
	for _, tc := range []struct {
		platform             string
		raw, submitted       int
		err                  error
		confirmed, uncertain int
		failed               bool
	}{
		{"linux", 84, 1, nil, 1, 0, false},
		{"linux", 1400, 8, nil, 8, 0, false},
		{"linux", 84, 8, failure, 0, 8, true},
		{"linux", 0, 1, nil, 0, 1, true},
		{"android", 1400, 8, nil, 8, 0, false},
		{"windows", 2, 2, nil, 2, 0, false},
		{"windows", 1, 2, failure, 1, 0, true},
		{"windows", 1, 2, nil, 1, 0, true},
		{"windows", 3, 2, nil, 0, 2, true},
	} {
		n, u, err := normalizeNativeWrite(tc.platform, tc.raw, tc.submitted, tc.err)
		if n != tc.confirmed || u != tc.uncertain || (err != nil) != tc.failed {
			t.Errorf("%+v: got %d %d %v", tc, n, u, err)
		}
	}
}

func TestCoreTunMixedBatchCountsOnlyValidLogicalPackets(t *testing.T) {
	base := newFakeTUN(nil)
	wrapped, err := newCoreTun(base, Config{})
	if err != nil {
		t.Fatal(err)
	}
	n, err := wrapped.Write([][]byte{ipv4Packet(), {0x45}, ipv4Packet()}, 0)
	if err != nil || n != 3 {
		t.Fatalf("mixed batch: %d %v", n, err)
	}
	if wrapped.inboundPackets.Load() != 2 || wrapped.droppedPackets.Load() != 1 || wrapped.inboundWriteErrors.Load() != 0 {
		t.Fatal("incorrect mixed batch accounting")
	}
}

func TestWirePaddingCallsCoreAndRespectsBound(t *testing.T) {
	cfg := Config{Interface: InterfaceConfig{InterfaceConfig: ProfileInterface{ChimeraMorph: true, ChimeraMaxPadding: 64}}}
	w, err := newCoreTun(newFakeTUN(nil), cfg)
	if err != nil {
		t.Fatal(err)
	}
	peer := new(awgdevice.Peer)
	for i := 0; i < 128; i++ {
		if n := w.selectWirePadding(peer, 84, 128, 32, 1420, 1452); n < 0 || n > 64 {
			t.Fatalf("bad padding %d", n)
		}
		if n := w.selectWirePadding(peer, 1420, 1452, 32, 1420, 1452); n != 0 {
			t.Fatal("full-size packet exceeded limit")
		}
	}
	if w.testMorphPaddedPackets() == 0 || w.testMorphPaddingBytes() == 0 {
		t.Fatal("Core never selected extra padding")
	}
	w.config.Enabled.Store(false)
	if n := w.selectWirePadding(peer, 84, 128, 32, 1420, 1452); n != 0 {
		t.Fatal("disabled Morph added padding")
	}
}

func TestBioCorePerPeerEvidenceAndDisabledMode(t *testing.T) {
	cfg := Config{Interface: InterfaceConfig{InterfaceConfig: ProfileInterface{ChimeraObserver: true, ChimeraSurvival: true, ChimeraMemory: true}}}
	w, err := newCoreTun(newFakeTUN(nil), cfg)
	if err != nil {
		t.Fatal(err)
	}
	a, b := new(awgdevice.Peer), new(awgdevice.Peer)
	samples := []awgdevice.ChimeraSendSample{{Inner: 84, Sealed: 128}}
	submit := w.beforeSend(a, samples)
	if submit == nil {
		t.Fatal("missing send callback")
	}
	submit(nil)
	w.observePeerReceive(a, 1)
	r := w.packetRuntime.PeerRuntime(a)
	other := w.packetRuntime.PeerRuntime(b)
	if !r.V102.Read().Active || r.V102.Read().Sequence != 2 {
		t.Fatalf("unexpected survival evidence: %+v", r.V102.Read())
	}
	m := r.V103.Read()
	if !m.Active || m.Samples == 0 || !m.InboundSeen || m.RemoteDeliveryVerified {
		t.Fatalf("unexpected memory: %+v", m)
	}
	if other.V102.Read().Sequence != 0 || other.V103.Read().Samples != 0 {
		t.Fatal("evidence crossed peer boundary")
	}
	e := w.runtimeEvidence()
	if e.SurvivalEvents != 2 || e.MemorySamples == 0 || e.MemoryInboundPeers != 1 {
		t.Fatalf("unexpected aggregate: %+v", e)
	}
	plain, err := newCoreTun(newFakeTUN(nil), Config{})
	if err != nil {
		t.Fatal(err)
	}
	if plain.beforeSend(a, samples) != nil {
		t.Fatal("disabled callback active")
	}
	plain.observePeerReceive(a, 1)
	if plain.runtimeEvidence().SurvivalEvents != 0 || plain.runtimeEvidence().MemorySamples != 0 {
		t.Fatal("disabled BioCore collected evidence")
	}
}
