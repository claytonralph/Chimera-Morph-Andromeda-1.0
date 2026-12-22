// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"archive/zip"
	"bytes"
	c "chimera.dev/contracts"
	h "chimera.dev/controller/telemetry/connectionhealth"
	d "chimera.dev/controller/telemetry/diagnostics"
	"chimera.dev/controller/telemetry/sessiondiag"
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestContractAWGDiagnosticBridgeEncryptedRoundTrips(t *testing.T) {
	ctx := context.Background()
	a, b := contractKeys(t)
	port := labUDPPort(t)
	other := labUDPPort(t)
	for other == port {
		other = labUDPPort(t)
	}
	server, st := contractLab(t, contractConfig(t, a, b, 1, 2, port, ""))
	client, ct := contractLab(t, contractConfig(t, b, a, 2, 1, other, labAddr(port)))
	m, e := sessiondiag.New(h.Config{Freshness: 15 * time.Second, RequiredSuccesses: 2}, 32)
	if e != nil {
		t.Fatal(e)
	}
	scope, e := m.Begin(1, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(server.Start(ctx, 1, c.CapabilityEvents))
	must(client.Start(ctx, 1, c.CapabilityEvents))
	ev, e := client.Events(ctx, 1, 0)
	must(e)
	for _, v := range ev {
		must(m.Event(v, time.Now()))
	}
	transfer := func(from, to *loopbackPacketDevice, p []byte) {
		t.Helper()
		select {
		case from.outbound <- p:
		case <-time.After(5 * time.Second):
			t.Fatal("submit timeout")
		}
		select {
		case got := <-to.inbound:
			if !bytes.Equal(got, p) {
				t.Fatal("packet mismatch")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("delivery timeout")
		}
	}
	roundtrip := func(i byte) {
		p := labPacket(2, 1, 84)
		p[28] = i
		transfer(*ct, *st, p)
		q := labPacket(1, 2, 84)
		q[28] = i
		transfer(*st, *ct, q)
	}
	roundtrip(1)
	health, e := client.Health(ctx, 1)
	must(e)
	if health.State != c.StateAuthenticated || !health.CountersAvailable || health.LocalRXBytes == 0 {
		t.Fatal("expected actual authenticated backend counters")
	}
	must(m.Health(health, time.Now()))
	snapshot, e := m.Read(time.Now())
	must(e)
	if snapshot.State != h.Initialising {
		t.Fatal("aggregate health incorrectly granted peer verification")
	}
	// This one-peer fixture owns both memory TUN endpoints and verifies every
	// byte on the other endpoint. This is path evidence for the fixture only.
	must(m.Authenticate(scope, time.Now()))
	for i := byte(2); i < 4; i++ {
		ticket, e := m.IssueProbe(scope, time.Now())
		must(e)
		roundtrip(i)
		must(m.CompleteProbe(ticket, h.Success, time.Now()))
	}
	snapshot, e = m.Read(time.Now())
	must(e)
	if snapshot.State != h.Operational {
		t.Fatal(snapshot)
	}
	must(client.Stop(ctx, 1))
	ev, e = client.Events(ctx, 1, 1)
	must(e)
	for _, v := range ev {
		must(m.Event(v, time.Now()))
	}
	snapshot, e = m.Read(time.Now())
	must(e)
	if snapshot.State != h.Disconnected {
		t.Fatal(snapshot)
	}
	var buf bytes.Buffer
	must(m.WriteBundle(&buf))
	z, e := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	must(e)
	if len(z.File) != 1 || z.File[0].Name != "diagnostics.json" {
		t.Fatal("unexpected bundle entries")
	}
	r, e := z.File[0].Open()
	must(e)
	defer r.Close()
	var v d.Snapshot
	must(json.NewDecoder(r).Decode(&v))
	if !v.Closed || v.Events[len(v.Events)-1].Kind != d.Stopped {
		t.Fatal("invalid diagnostic lifecycle")
	}
	success := 0
	for _, event := range v.Events {
		if event.Kind == d.ProbeSucceeded {
			success++
		}
	}
	if success != 2 {
		t.Fatal("wrong probe evidence")
	}
}

func TestApplicationManagerCollectorRealEncryptedTraffic(t *testing.T) {
	ctx := t.Context()
	a, b := contractKeys(t)
	port := labUDPPort(t)
	other := labUDPPort(t)
	for other == port {
		other = labUDPPort(t)
	}
	server, st := contractLab(t, contractConfig(t, a, b, 1, 2, port, ""))
	mustStart := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	mustStart(server.Start(ctx, 1, 0))
	defer server.Close(context.Background())
	m := NewManager(nil)
	app := NewApplicationManager(m)
	var clientTUN *loopbackPacketDevice
	app.connect = func(_, _ string) error {
		tun, core, dev := labDevice(t, contractConfig(t, b, a, 2, 1, other, labAddr(port)))
		clientTUN = tun
		m.dev, m.core, m.iface, m.startedAt = dev, core, "memory", time.Now()
		m.cleanup = func() error { return nil }
		return nil
	}
	o, e := sessiondiag.NewCollector(h.Config{Freshness: 15 * time.Second, RequiredSuccesses: 2}, 32)
	mustStart(e)
	mustStart(app.Connect("private profile", "memory"))
	defer app.Disconnect()
	mustStart(app.Observe(ctx, func(ctx context.Context, g c.Generation, src c.ObservationSource) error {
		if _, ok := src.(c.Backend); ok {
			t.Fatal("observer exposed actuation")
		}
		return o.Observe(ctx, g, src)
	}))
	transfer := func(from, to *loopbackPacketDevice, p []byte) {
		t.Helper()
		select {
		case from.outbound <- p:
		case <-time.After(5 * time.Second):
			t.Fatal("submit timeout")
		}
		select {
		case got := <-to.inbound:
			if !bytes.Equal(got, p) {
				t.Fatal("packet mismatch")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("delivery timeout")
		}
	}
	transfer(clientTUN, *st, labPacket(2, 1, 84))
	transfer(*st, clientTUN, labPacket(1, 2, 84))
	mustStart(app.Observe(ctx, o.Observe))
	s, e := o.Snapshot()
	mustStart(e)
	if s.State == h.Operational || s.EvidenceFresh {
		t.Fatal("aggregate evidence granted operational status", s)
	}
	mustStart(app.Disconnect())
	mustStart(app.Observe(ctx, o.Observe))
	s, e = o.Snapshot()
	mustStart(e)
	if s.State != h.Disconnected {
		t.Fatal(s)
	}
}
