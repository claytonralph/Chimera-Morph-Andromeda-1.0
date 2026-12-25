// SPDX-License-Identifier: Apache-2.0

package intelligence

import (
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

func half() float64 { return 0.5 }

func hasKind(a Assessment, kind string, min float64) bool {
	for _, h := range a.Hypotheses {
		if h.Kind == kind && h.Confidence >= min {
			return true
		}
	}
	return false
}

func TestThompsonSamplingMedianDrawIsThePlan(t *testing.T) {
	e := NewEngine(ladder, nil)
	p := e.Plan(e.Assess())
	if got := e.SampleOrder(p, half); strings.Join(got, ",") != strings.Join(p.Order, ",") {
		t.Fatalf("median draw %v differs from plan %v", got, p.Order)
	}
}

// With little evidence the draws vary, so a transport just behind the leader
// is sometimes tried first; with a lot of evidence the order settles.
func TestThompsonSamplingExploresUncertainTransports(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2)).Float64
	firsts := func(e *Engine) map[string]int {
		p := e.Plan(e.Assess())
		c := map[string]int{}
		for range 2000 {
			c[e.SampleOrder(p, rnd)[0]]++
		}
		return c
	}
	fresh := NewEngine([]string{"quic", "http3"}, nil)
	c := firsts(fresh)
	if c["http3"] < 100 || c["quic"] < 1000 {
		t.Fatalf("an uncertain runner-up is never explored: %v", c)
	}
	known := &Model{Version: modelVersion, Rungs: map[string]*RungStats{"quic": {Success: 200}, "http3": {Success: 60, Failure: 60}}}
	if c := firsts(NewEngine([]string{"quic", "http3"}, known)); c["http3"] > 20 {
		t.Fatalf("well-known transports still shuffled: %v", c)
	}
}

// feed sends n ticks of rate kbit/s with the given probe round trip.
func feed(e *Engine, rung string, n int, kbps float64, rtt time.Duration, lostEvery int) {
	for i := range n {
		e.Throughput(rung, uint64(kbps*1000/8*2), 1000, 2*time.Second)
		e.Probe(rung, rtt, lostEvery > 0 && i%lostEvery == 0)
	}
}

func TestBandwidthCapIsRecognisedAndEscaped(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.Activated("direct")
	e.Established("direct")
	feed(e, "direct", 10, 80000, 30*time.Millisecond, 0) // 80 Mbit/s earlier
	feed(e, "direct", 3, 50, 30*time.Millisecond, 0)     // idle
	feed(e, "direct", 8, 1000, 120*time.Millisecond, 0)  // held to 1 Mbit/s, queue building
	a := e.Assess()
	if !hasKind(a, ThreatBandwidthCap, 0.7) {
		t.Fatalf("cap not seen: %+v", a.Hypotheses)
	}
	p := e.Plan(a)
	if !p.LeaveActive || !strings.Contains(strings.Join(p.Actions, ";"), "1.0 Mbit/s") {
		t.Fatalf("cap not escaped: %+v", p)
	}
	if p.Order[0] == "direct" {
		t.Fatalf("capped transport still first: %v", p.Order)
	}
	// The memory keeps the network's best for next time.
	if e.Model().Rungs["direct"].PeakKbps < 70000 {
		t.Fatal("peak not remembered")
	}
}

func TestSlowServerIsNotACap(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.Activated("direct")
	e.Established("direct")
	feed(e, "direct", 10, 80000, 30*time.Millisecond, 0)
	feed(e, "direct", 8, 1000, 31*time.Millisecond, 0) // flat, but no queue: the far end is slow
	a := e.Assess()
	if hasKind(a, ThreatBandwidthCap, 0.6) || e.Plan(a).LeaveActive {
		t.Fatalf("a slow download without queueing was taken for a cap: %+v", a.Hypotheses)
	}
}

func TestCapOnEveryTransportMeansStayPut(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.Activated("direct")
	e.Established("direct")
	feed(e, "direct", 10, 80000, 30*time.Millisecond, 0)
	feed(e, "direct", 8, 1000, 120*time.Millisecond, 0)
	e.Plan(e.Assess())
	e.Activated("quic")
	e.Established("quic")
	feed(e, "quic", 10, 30, 30*time.Millisecond, 0)
	feed(e, "quic", 8, 1100, 130*time.Millisecond, 0)
	p := e.Plan(e.Assess())
	if p.LeaveActive || !strings.Contains(strings.Join(p.Actions, ";"), "network itself is capped") {
		t.Fatalf("switching on a network-wide cap: %+v", p)
	}
}

func TestSteadyDeclineIsCaughtEarly(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.Activated("direct")
	e.Established("direct")
	for i := range 90 {
		e.Probe("direct", time.Duration(40+i*45/90)*time.Millisecond, false) // 40 -> 85 ms
	}
	a := e.Assess()
	if !hasKind(a, ThreatWorsening, 0.5) || hasKind(a, ThreatThrottling, 0.5) {
		t.Fatalf("steady decline: %+v", a.Hypotheses)
	}
	if p := e.Plan(a); !p.EarlyStandby || p.LeaveActive {
		t.Fatalf("decline should check early, not leave: %+v", p)
	}
}

func TestOneStepIsNotADecline(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.Activated("direct")
	e.Established("direct")
	for i := range 90 {
		ms := 40
		if i >= 45 {
			ms = 85
		}
		e.Probe("direct", time.Duration(ms)*time.Millisecond, false)
	}
	if a := e.Assess(); hasKind(a, ThreatWorsening, 0.5) {
		t.Fatalf("a single step read as a steady decline: %+v", a.Hypotheses)
	}
}

func TestRisingLossIsCaughtEarly(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.Activated("direct")
	e.Established("direct")
	for i := range 90 {
		lost := i >= 60 && i%5 == 0 // 0% early, 20% in the last third
		e.Probe("direct", 40*time.Millisecond, lost)
	}
	if a := e.Assess(); !hasKind(a, ThreatWorsening, 0.5) {
		t.Fatalf("rising loss missed: %+v", a.Hypotheses)
	}
}

// inspect makes the engine read deep inspection (connections open, the
// tunnel inside them dropped).
func inspect(e *Engine) {
	e.CarrierReachable("quic")
	e.NeverConnected("quic")
	e.CarrierReachable("http3")
	e.NeverConnected("http3")
}

func TestShapeEvolutionKeepsSurvivorsAndDropsFailures(t *testing.T) {
	e := NewEngine(ladder, nil)
	inspect(e)
	e.Activated("tls")
	e.Established("tls")
	rnd := rand.New(rand.NewPCG(3, 4)).Float64
	now := time.Unix(1_000_000, 0)
	a := e.Assess()
	if shapePressure(a) < 0.5 {
		t.Fatalf("no shape pressure under inspection: %+v", a.Hypotheses)
	}
	if !e.ShapeTick(now, a, rnd) {
		t.Fatal("evolution did not start")
	}
	p := e.Plan(e.Assess())
	if p.Posture != PostureEvolve || p.Shape == nil || !p.Shape.valid() {
		t.Fatalf("plan does not carry the shape: %+v", p)
	}
	// The first shape is cut: it is marked failed and another is tried.
	first := *p.Shape
	e.Died("tls", 40*time.Second)
	e.Activated("tls")
	e.Established("tls")
	now = now.Add(time.Minute)
	e.ShapeTick(now, a, rnd)
	// Whatever runs now survives a full trial.
	second, _, _ := e.Shape()
	now = now.Add(ShapeTrial + time.Second)
	e.ShapeTick(now, a, rnd)
	m := e.Model()
	var f, s float64
	for _, sh := range m.Shapes {
		if sh.Shape == first {
			f += sh.Failed
		}
		if sh.Shape == second {
			s += sh.Survived
		}
	}
	if f < 1 || s < 1 || len(m.Shapes) > maxShapes {
		t.Fatalf("outcomes not recorded: %+v", m.Shapes)
	}
	// Remembered per network, and favoured there next time.
	raw, _ := json.Marshal(m)
	var back Model
	_ = json.Unmarshal(raw, &back)
	e2 := NewEngine(ladder, &back)
	inspect(e2)
	e2.Activated("tls")
	e2.Established("tls")
	wins := 0
	for i := range 50 {
		e3 := NewEngine(ladder, &back)
		inspect(e3)
		e3.Activated("tls")
		e3.Established("tls")
		e3.ShapeTick(now, e3.Assess(), rand.New(rand.NewPCG(uint64(i), 9)).Float64)
		if sh, _, _ := e3.Shape(); sh == second {
			wins++
		}
	}
	if wins < 10 {
		t.Fatalf("the surviving shape is rarely chosen again (%d/50)", wins)
	}
	// Pressure gone for a while: back to the profile's own shape.
	if !e.ShapeTick(now.Add(shapeCalm+time.Minute), Assessment{}, rnd) || e.shape != nil {
		t.Fatal("evolution did not stand down")
	}
}

func TestShapesFromMemoryAreChecked(t *testing.T) {
	bad := &Model{Version: modelVersion, Rungs: map[string]*RungStats{}, Shapes: []ShapeStats{
		{Shape: Shape{Profile: 9, JitterUS: 100}}, {Shape: Shape{Profile: 3, JitterUS: 99999}},
		{Shape: Shape{Profile: 3, JitterUS: 800, GapUS: 1000}, Survived: 1e9}, {Shape: Shape{Profile: 3, JitterUS: 800, GapUS: 1000}},
	}}
	e := NewEngine(ladder, bad)
	if len(e.model.Shapes) != 1 || e.model.Shapes[0].Survived > 1000 {
		t.Fatalf("unchecked shapes kept: %+v", e.model.Shapes)
	}
}

func TestMutationsStayInBounds(t *testing.T) {
	rnd := rand.New(rand.NewPCG(5, 6)).Float64
	s := seedShapes[0]
	for range 1000 {
		s = mutate(s, rnd)
		if !s.valid() || s.JitterUS < 100 || (s.Profile != shapeBalanced && s.Profile != shapeDiversity) {
			t.Fatalf("mutation out of bounds: %+v", s)
		}
	}
}

// A slower transport is not a capped one: QUIC's own ceiling far below
// direct UDP's best, with no queue building, is no reading at all.
func TestSlowerTransportIsNotACap(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.Activated("direct")
	e.Established("direct")
	feed(e, "direct", 10, 850000, 30*time.Millisecond, 0)
	e.Activated("quic")
	e.Established("quic")
	feed(e, "quic", 10, 47000, 31*time.Millisecond, 0)
	if a := e.Assess(); len(a.Hypotheses) != 0 {
		t.Fatalf("a slower transport read as interference: %+v", a.Hypotheses)
	}
}

// A speed cap is no reason to change the traffic shape.
func TestSpeedCapDoesNotStartShapeEvolution(t *testing.T) {
	e := NewEngine(ladder, nil)
	e.Activated("direct")
	e.Established("direct")
	feed(e, "direct", 10, 80000, 30*time.Millisecond, 0)
	feed(e, "direct", 8, 1000, 140*time.Millisecond, 0)
	a := e.Assess()
	if !hasKind(a, ThreatBandwidthCap, 0.7) {
		t.Fatalf("setup: no cap reading %+v", a.Hypotheses)
	}
	if shapePressure(a) >= 0.5 || e.ShapeTick(time.Unix(1, 0), a, half) {
		t.Fatal("a speed cap started shape evolution")
	}
}
