// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	c "chimera.dev/contracts"
	h "chimera.dev/controller/telemetry/connectionhealth"
	"chimera.dev/controller/telemetry/sessiondiag"
	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

type faultReceiveBind struct {
	awgconn.Bind
	fail          atomic.Bool
	faults        atomic.Int32
	opens         atomic.Int32
	failOpen      atomic.Bool
	failedOpens   atomic.Int32
	lastRequested atomic.Uint32
	lastActual    atomic.Uint32
}

func (b *faultReceiveBind) Open(p uint16) ([]awgconn.ReceiveFunc, uint16, error) {
	b.lastRequested.Store(uint32(p))
	if b.failOpen.CompareAndSwap(true, false) {
		b.failedOpens.Add(1)
		return nil, 0, errors.New("injected socket open failure")
	}
	fs, port, err := b.Bind.Open(p)
	if err != nil {
		return nil, port, err
	}
	b.opens.Add(1)
	b.lastActual.Store(uint32(port))
	for i, f := range fs {
		fs[i] = func(bufs [][]byte, sizes []int, eps []awgconn.Endpoint) (int, error) {
			n, e := f(bufs, sizes, eps)
			if e == nil && n > 0 && b.fail.CompareAndSwap(true, false) {
				b.faults.Add(1)
				return 0, &net.OpError{Op: "read", Net: "udp", Err: errors.New("injected permanent receive failure")}
			}
			return n, e
		}
	}
	return fs, port, nil
}
func TestReceiveRecoveryEncryptedWorkerDeath(t *testing.T) {
	testReceiveRecoveryEncryptedWorkerDeath(t, false, false)
}
func TestReceiveRecoveryPreservesPortAfterFailedOpen(t *testing.T) {
	testReceiveRecoveryEncryptedWorkerDeath(t, true, false)
}
func TestReceiveRecoveryOrdinaryAlternateSubnet(t *testing.T) {
	testReceiveRecoveryEncryptedWorkerDeath(t, false, true)
}
func testReceiveRecoveryEncryptedWorkerDeath(t *testing.T, failOpen, alternate bool) {
	a, e := GenerateKeyPair()
	if e != nil {
		t.Fatal(e)
	}
	b, e := GenerateKeyPair()
	if e != nil {
		t.Fatal(e)
	}
	port := labUDPPort(t)
	subnet := "10.203.71"
	second, third := byte(203), byte(71)
	if alternate {
		subnet = "10.77.12"
		second, third = 77, 12
	}
	sc, e := ParseConfig(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s.1/24\nMTU = 1420\nListenPort = %d\n[Peer]\nPublicKey = %s\nAllowedIPs = %s.2/32\n", a.PrivateKey, subnet, port, b.PublicKey, subnet))
	if e != nil {
		t.Fatal(e)
	}
	cc, e := ParseConfig(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s.2/24\nMTU = 1420\n[Peer]\nPublicKey = %s\nAllowedIPs = %s.1/32\nEndpoint = 127.0.0.1:%d\nPersistentKeepalive = 25\n", b.PrivateKey, subnet, a.PublicKey, subnet, port))
	if e != nil {
		t.Fatal(e)
	}
	st, _, _ := labDevice(t, sc)
	bind := &faultReceiveBind{Bind: awgconn.NewStdNetBind()}
	ct, core, dev := labDeviceWithBind(t, cc, bind)
	r := newReceiveRecovery(dev, func(string, ...any) {}, core.inboundPackets.Load)
	dev.SetChimeraReceiveStoppedCallback(r.OnStopped)
	// The actual device and recovery owner are observed via the permanent contract.
	m := NewManager(nil)
	bContract := &ContractBackend{manager: m, nativeExecution: configuredNativeExecution(cc), connect: func() error {
		m.dev, m.core, m.rxRecovery, m.startedAt = dev, core, r, time.Now()
		m.expectsHandshake = true
		return nil
	}}
	if e := bContract.Start(t.Context(), 1, c.CapabilityEvents); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := bContract.Close(context.Background()); e != nil {
			t.Error(e)
		}
	})
	collector, e := sessiondiag.NewCollector(h.Config{Freshness: time.Minute, RequiredSuccesses: 2}, 32)
	if e != nil {
		t.Fatal(e)
	}
	if e = collector.Observe(t.Context(), 1, bContract); e != nil {
		t.Fatal(e)
	}
	pkt := func(src, dst, seq byte) []byte {
		p := labPacket(src, dst, 84)
		p[13] = second
		p[14] = third
		p[17] = second
		p[18] = third
		p[28] = seq
		return p
	}
	send := func(d *loopbackPacketDevice, p []byte) {
		t.Helper()
		select {
		case d.outbound <- p:
		case <-time.After(5 * time.Second):
			t.Fatal("send timeout")
		}
	}
	recv := func(d *loopbackPacketDevice, p []byte) {
		t.Helper()
		select {
		case got := <-d.inbound:
			if !bytes.Equal(got, p) {
				t.Fatal("payload mismatch")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("receive timeout")
		}
	}
	p := pkt(2, 1, 0)
	send(ct, p)
	recv(st, p)
	p = pkt(1, 2, 0)
	send(st, p)
	recv(ct, p)
	before := bind.opens.Load()
	boundPort := bind.lastActual.Load()
	if failOpen {
		bind.failOpen.Store(true)
	}
	gen := dev.ChimeraReceiveGeneration()
	bind.fail.Store(true)
	send(st, pkt(1, 2, 1))
	deadline := time.Now().Add(5 * time.Second)
	for r.State() != rxRebound && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if bind.faults.Load() != 1 || bind.opens.Load() != before+1 || r.State() != rxRebound {
		t.Fatalf("faults=%d opens=%d state=%d", bind.faults.Load(), bind.opens.Load(), r.State())
	}
	if state := m.Status().ReceiveRecoveryState; state != "rebound_unverified" {
		t.Fatalf("rebind display claimed recovery without fresh inbound traffic: %s", state)
	}
	// Poll only after rebind: a fast recovery must still invalidate evidence.
	events, e := bContract.Events(t.Context(), 1, 1)
	if e != nil || len(events) != 2 || events[0].State != c.StateRecovering || events[1].State != c.StateReboundUnverified {
		t.Fatal(events, e)
	}
	if e = collector.Observe(t.Context(), 1, bContract); e != nil {
		t.Fatal(e)
	}
	snapshot, e := collector.Snapshot()
	if e != nil || snapshot.State != h.Degraded || snapshot.EvidenceFresh {
		t.Fatal(snapshot, e)
	}
	if failOpen && (bind.failedOpens.Load() != 1 || bind.lastRequested.Load() != boundPort || bind.lastActual.Load() != boundPort) {
		t.Fatalf("failed opens=%d original port=%d retry requested=%d actual=%d", bind.failedOpens.Load(), boundPort, bind.lastRequested.Load(), bind.lastActual.Load())
	}
	if _, applied, err := dev.ChimeraRecoverReceive(gen); applied || err != nil {
		t.Fatal("stale backend generation accepted")
	}
	for i := byte(2); i < 22; i++ {
		p = pkt(2, 1, i)
		send(ct, p)
		recv(st, p)
		p = pkt(1, 2, i)
		send(st, p)
		recv(ct, p)
	}
	if e = collector.Observe(t.Context(), 1, bContract); e != nil {
		t.Fatal(e)
	}
	snapshot, e = collector.Snapshot()
	if e != nil || snapshot.State == h.Operational || snapshot.EvidenceFresh {
		t.Fatal(snapshot, e)
	}
	if state := m.Status().ReceiveRecoveryState; state != "local_inbound_resumed" {
		t.Fatalf("fresh local inbound status unavailable: %s", state)
	}
	dev.Down()
	after := bind.opens.Load()
	if _, applied, err := dev.ChimeraRecoverReceive(dev.ChimeraReceiveGeneration()); applied || err != nil || bind.opens.Load() != after {
		t.Fatal("recovery reopened down device")
	}
	if e = bContract.Stop(t.Context(), 1); e != nil {
		t.Fatal(e)
	}
	if e = collector.Observe(t.Context(), 1, bContract); e != nil {
		t.Fatal(e)
	}
	snapshot, e = collector.Snapshot()
	if e != nil || snapshot.State != h.Disconnected {
		t.Fatal(snapshot, e)
	}
}
