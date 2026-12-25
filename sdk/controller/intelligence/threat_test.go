// SPDX-License-Identifier: Apache-2.0

package intelligence

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var ladder = []string{"direct", "quic", "http3", "tls"}

func kinds(a Assessment) string {
	var k []string
	for _, h := range a.Hypotheses {
		if h.Confidence >= 0.5 {
			k = append(k, h.Kind)
		}
	}
	return strings.Join(k, ",")
}

func TestCalmNetwork(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.Activated("direct")
	e.Established("direct")
	for i := 0; i < 15; i++ {
		e.Probe("direct", 20*time.Millisecond, false)
	}
	a := e.Assess()
	p := e.Plan(a)
	if a.Threat != 0 || len(a.Hypotheses) != 0 || p.Order[0] != "direct" || p.Posture != PostureNormal || p.RotateEvery != 0 {
		t.Fatalf("calm network: %+v %+v", a, p)
	}
}

func TestUDPBlockSkipsUDPTransports(t *testing.T) {
	e := NewEngine(ladder, nil)
	for _, r := range []string{"direct", "quic", "http3"} {
		e.Activated(r)
		e.NeverConnected(r)
	}
	e.Activated("tls")
	e.Established("tls")
	a := e.Assess()
	if !strings.HasPrefix(kinds(a), ThreatUDPBlock) || a.Threat != 3 {
		t.Fatalf("assessment %+v", a)
	}
	p := e.Plan(a)
	if p.Order[0] != "tls" || p.Posture != PostureDiversity {
		t.Fatalf("plan %+v", p)
	}
	// Next session on the same network starts on TLS straight away.
	next := NewEngine(ladder, roundTrip(t, e.Model()))
	if o := next.Plan(next.Assess()).Order; o[0] != "tls" {
		t.Fatalf("remembered order %v", o)
	}
}

func TestVPNProtocolBlock(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.Activated("direct")
	e.NeverConnected("direct")
	e.Activated("quic")
	e.Established("quic")
	a := e.Assess()
	if kinds(a) != ThreatVPNProtocol {
		t.Fatalf("assessment %+v", a)
	}
	if o := e.Plan(a).Order; o[0] != "quic" {
		t.Fatalf("order %v", o)
	}
}

func TestQUICBlockKeepsDirect(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.Activated("direct")
	e.Established("direct")
	for _, r := range []string{"quic", "http3"} {
		e.Activated(r)
		e.NeverConnected(r)
	}
	a := e.Assess()
	if kinds(a) != ThreatQUICBlock {
		t.Fatalf("assessment %+v", a)
	}
	if o := e.Plan(a).Order; o[0] != "direct" || o[1] != "tls" {
		t.Fatalf("order %v", o)
	}
}

func TestKillTimerPlansRotation(t *testing.T) {
	e := NewEngine(ladder, nil)
	two := NewEngine(ladder, nil)
	for _, r := range []string{"direct", "quic"} {
		two.Activated(r)
		two.Established(r)
		two.Died(r, 20*time.Second)
	}
	if p := two.Plan(two.Assess()); p.RotateEvery != 0 {
		t.Fatalf("two similar cuts already rotate: %+v", p)
	}
	for i, r := range []string{"direct", "quic", "direct"} {
		e.Activated(r)
		e.Established(r)
		e.Died(r, time.Duration(20+i)*time.Second)
	}
	a := e.Assess()
	var timer time.Duration
	for _, h := range a.Hypotheses {
		if h.Kind == ThreatKillTimer {
			timer = h.Timer
		}
	}
	if timer != 20*time.Second {
		t.Fatalf("kill timer %v in %+v", timer, a)
	}
	p := e.Plan(a)
	if p.RotateEvery != 14*time.Second || !strings.Contains(strings.Join(p.Actions, ";"), "fresh connection") {
		t.Fatalf("plan %+v", p)
	}
}

func TestInconsistentLifetimesAreNotATimer(t *testing.T) {
	e := NewEngine(ladder, nil)
	for _, life := range []time.Duration{20 * time.Second, 300 * time.Second, 45 * time.Second} {
		e.Activated("direct")
		e.Established("direct")
		e.Died("direct", life)
	}
	for _, h := range e.Assess().Hypotheses {
		if h.Kind == ThreatKillTimer {
			t.Fatalf("random cuts read as a timer: %+v", h)
		}
	}
}

func TestThrottlingByLossAndLatency(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.Activated("direct")
	e.Established("direct")
	for i := 0; i < 15; i++ {
		e.Probe("direct", 30*time.Millisecond, i%2 == 0)
	}
	a := e.Assess()
	p := e.Plan(a)
	if kinds(a) != ThreatThrottling || !p.LeaveActive {
		t.Fatalf("loss: %+v %+v", a, p)
	}
	slow := NewEngine(ladder, nil)
	slow.Activated("direct")
	slow.Established("direct")
	for i := 0; i < 10; i++ {
		slow.Probe("direct", 30*time.Millisecond, false)
	}
	for i := 0; i < 15; i++ {
		slow.Probe("direct", 400*time.Millisecond, false)
	}
	if kinds(slow.Assess()) != ThreatThrottling {
		t.Fatalf("latency: %+v", slow.Assess())
	}
}

func TestTLSResetsAndServerBlocked(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.CarrierError("tls", "read tcp: connection reset by peer")
	e.CarrierError("tls", "read tcp: connection reset by peer") // same error, counted once
	e.CarrierError("tls", "EOF")
	for _, r := range ladder {
		e.Activated(r)
		e.NeverConnected(r)
	}
	a := e.Assess()
	if a.Threat != 4 || !strings.Contains(kinds(a), ThreatServerBlocked) || !strings.Contains(kinds(a), ThreatTLSInterfere) {
		t.Fatalf("assessment %+v", a)
	}
}

func TestPortBlock(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.Activated("direct")
	e.Established("direct")
	e.DirectOnSpare(true)
	a := e.Assess()
	if kinds(a) != ThreatPortBlock {
		t.Fatalf("assessment %+v", a)
	}
}

func TestMemoryDecays(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.Activated("direct")
	e.NeverConnected("direct")
	m := e.Model()
	for i := 0; i < 6; i++ {
		e2 := NewEngine(ladder, m)
		e2.Activated("direct")
		e2.Established("direct")
		m = e2.Model()
	}
	if o := NewEngine(ladder, m).Plan(Assessment{}).Order; o[0] != "direct" {
		t.Fatalf("old failure dominated fresh successes: %v", o)
	}
}

func roundTrip(t *testing.T, m *Model) *Model {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var out Model
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

func TestThrottledUDPPrefersTCP(t *testing.T) {
	e := NewEngine(ladder, nil)
	for _, r := range []string{"direct", "quic"} {
		e.Activated(r)
		e.Established(r)
		e.Degraded(r)
	}
	p := e.Plan(e.Assess())
	if p.Order[0] != "tls" {
		t.Fatalf("order %v", p.Order)
	}
}

func TestThrottlingIsRememberedAndForgotten(t *testing.T) {
	e := NewEngine(ladder, nil)
	for _, r := range []string{"direct", "quic"} {
		e.Activated(r)
		e.Established(r)
		e.Degraded(r)
	}
	next := NewEngine(ladder, roundTrip(t, e.Model()))
	if o := next.Plan(next.Assess()).Order; o[0] != "tls" {
		t.Fatalf("remembered throttling ignored: %v", o)
	}
	next.Activated("direct")
	next.Established("direct")
	for i := 0; i < probeWindow; i++ {
		next.Probe("direct", 20*time.Millisecond, false)
	}
	if next.Model().Rungs["direct"].Throttled != 0 {
		t.Fatal("a clean window did not clear the throttling memory")
	}
}

func FuzzRememberedModel(f *testing.F) {
	f.Add([]byte(`{"v":1,"rungs":{"direct":{"s":1,"f":2,"life":[20,21,19]},"tls":{"s":3}}}`))
	f.Add([]byte(`{"v":1,"rungs":{"quic":{"s":-5,"f":1e308,"rtt":-1,"life":[1e9,-3]}}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var m Model
		if json.Unmarshal(raw, &m) != nil {
			return
		}
		e := NewEngine(ladder, &m)
		for _, r := range ladder {
			e.Activated(r)
			e.Probe(r, time.Millisecond, false)
		}
		p := e.Plan(e.Assess())
		if len(p.Order) != len(ladder) {
			t.Fatalf("order %v", p.Order)
		}
		for _, sc := range p.Scores {
			if sc != sc || sc > 1 || sc < -1 {
				t.Fatalf("score out of range: %v", p.Scores)
			}
		}
		if p.RotateEvery < 0 || p.RotateEvery > time.Hour {
			t.Fatalf("rotation %v", p.RotateEvery)
		}
	})
}

func TestLocalNetworkDownExplainsEverything(t *testing.T) {
	e := NewEngine(ladder, nil)
	for _, r := range ladder {
		e.Activated(r)
		e.NeverConnected(r)
	}
	e.Diagnosed(Diagnosis{LocalNetwork: false})
	a := e.Assess()
	if a.Threat != 0 || kinds(a) != ThreatLocalDown {
		t.Fatalf("assessment %+v", a)
	}
}

func TestDiagnosisSeparatesServerBlockFromDeepInspection(t *testing.T) {
	fail := func(tcp string) Assessment {
		e := NewEngine(ladder, nil)
		for _, r := range ladder {
			e.Activated(r)
			e.NeverConnected(r)
		}
		e.Diagnosed(Diagnosis{LocalNetwork: true, ServerTCP: tcp})
		return e.Assess()
	}
	if a := fail("timeout"); !strings.HasPrefix(kinds(a), ThreatServerBlocked) || a.Hypotheses[0].Confidence < 0.9 {
		t.Fatalf("TCP timeout: %+v", a)
	}
	if a := fail("open"); !strings.HasPrefix(kinds(a), ThreatTLSInterfere) {
		t.Fatalf("TCP open, no TLS session: %+v", a)
	}
}

func TestTLSCutAfterTCPOpens(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.Activated("direct")
	e.Established("direct")
	e.CarrierUnreachable("tls", "")
	e.Diagnosed(Diagnosis{LocalNetwork: true, ServerTCP: "open"})
	if !strings.Contains(kinds(e.Assess()), ThreatTLSInterfere) {
		t.Fatalf("assessment %+v", e.Assess())
	}
}

func TestReachableThenSilentIsDeepInspection(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.Activated("direct")
	e.NeverConnected("direct")
	e.CarrierReachable("quic")
	e.Activated("quic")
	e.NeverConnected("quic") // the QUIC connection opened, the tunnel inside never worked
	e.Activated("tls")
	e.Established("tls")
	a := e.Assess()
	if !strings.Contains(kinds(a), ThreatDeepInspect) {
		t.Fatalf("assessment %+v", a)
	}
	if p := e.Plan(a); p.Order[0] != "tls" || p.Posture != PostureDiversity {
		t.Fatalf("plan %+v", p)
	}
}

func TestReachabilityShapesTheOrder(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.Activated("direct")
	e.NeverConnected("direct")
	e.CarrierUnreachable("quic", "timeout: no recent network activity")
	e.CarrierReachable("http3")
	if o := e.Plan(e.Assess()).Order; o[0] != "http3" {
		t.Fatalf("order %v", o)
	}
}

func TestTimerDisproved(t *testing.T) {
	e := NewEngine(ladder, nil)
	for i := 0; i < 3; i++ {
		e.Activated("direct")
		e.Established("direct")
		e.Died("direct", 20*time.Second)
	}
	if e.Plan(e.Assess()).RotateEvery == 0 {
		t.Fatal("timer not learned")
	}
	e.TimerDisproved()
	if p := e.Plan(e.Assess()); p.RotateEvery != 0 {
		t.Fatalf("disproved timer still rotates: %+v", p)
	}
	if len(e.Model().Rungs["direct"].Lifetimes) != 0 {
		t.Fatal("disproved lifetimes kept in memory")
	}
}

func TestKillTimerExplainsResetsAndLoss(t *testing.T) {
	e := NewEngine(ladder, nil)
	for _, r := range []string{"direct", "quic", "tls"} {
		e.Activated(r)
		e.Established(r)
		e.Died(r, 19*time.Second)
	}
	e.CarrierError("tls", "EOF")
	e.CarrierError("tls", "connection reset by peer")
	e.Degraded("direct")
	e.Degraded("quic")
	e.Diagnosed(Diagnosis{LocalNetwork: true, ServerTCP: "open"})
	e.Activated("direct")
	e.Established("direct")
	for i := 0; i < 15; i++ {
		e.Probe("direct", 5*time.Millisecond, i%2 == 0)
	}
	if k := kinds(e.Assess()); k != ThreatKillTimer {
		t.Fatalf("kill timer should explain everything, got %q", k)
	}
}
