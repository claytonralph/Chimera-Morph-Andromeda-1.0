// SPDX-License-Identifier: Apache-2.0

package autopilot

import (
	"strings"
	"testing"
	"time"
)

type memMap map[string][]byte

func (m memMap) Recall(n string) ([]byte, bool) { r, ok := m[n]; return r, ok }
func (m memMap) Remember(n string, r []byte)    { m[n] = r }

// sim drives a brain against a network that lets only some rungs through.
type sim struct {
	t       *testing.T
	b       *Brain
	now     time.Time
	active  string
	open    map[string]bool
	rx      uint64
	hs      time.Time
	history []string
	// killAfter > 0: the censor cuts every connection after this long.
	killAfter time.Duration
	flowStart time.Time
	rotations int
	races     int
	bytesRx   uint64
}

func newSim(t *testing.T, rungs []string, mem Memory, network string, open ...string) *sim {
	b, err := New(rungs, Config{Rand: func() float64 { return 0.5 }}, mem, network)
	if err != nil {
		t.Fatal(err)
	}
	s := &sim{t: t, b: b, now: time.Unix(1_800_000_000, 0), open: map[string]bool{}}
	for _, o := range open {
		s.open[o] = true
	}
	s.apply(b.Start(s.now))
	return s
}

func (s *sim) apply(d Decision) {
	if !d.Switch {
		return
	}
	if len(d.Race) > 0 {
		// Simulated race: a carrier connects if the network lets it through
		// (a kill timer does not stop a fresh connection from opening).
		winner := ""
		var checks []CarrierCheck
		for _, r := range d.Race {
			ok := s.open[r]
			checks = append(checks, CarrierCheck{Rung: r, Connected: ok, Err: map[bool]string{false: "timeout"}[ok]})
			if ok && winner == "" {
				winner = r
			}
		}
		s.races++
		if next := s.b.RaceResult(s.now, winner, checks); next.Switch {
			s.apply(next)
			return
		}
		if winner == "" {
			return
		}
		d.To = winner
	}
	s.active = d.To
	if d.Rotate {
		s.rotations++
	} else {
		s.history = append(s.history, d.To)
	}
	s.flowStart = s.now
	s.b.Activated(s.now)
}

// netDown simulates the device's own network disappearing.
func (s *sim) observe(o Observation) { s.apply(s.b.Observe(o)) }

func (s *sim) run(d time.Duration) {
	for end := s.now.Add(d); s.now.Before(end); {
		s.now = s.now.Add(2 * time.Second)
		alive := s.open[s.active] && (s.killAfter == 0 || s.now.Sub(s.flowStart) < s.killAfter)
		if alive {
			s.rx += 148
			if s.hs.IsZero() || s.now.Sub(s.hs) > 2*time.Minute {
				s.hs = s.now
			}
		}
		s.apply(s.b.Observe(Observation{Now: s.now, LastHandshake: s.hs, Received: s.rx, TransportUp: true}))
	}
}

func TestDirectWorksStaysDirect(t *testing.T) {
	s := newSim(t, LadderOrder, nil, "", RungDirect, RungQUIC, RungTLS)
	s.run(30 * time.Minute)
	if s.active != RungDirect || len(s.history) != 1 {
		t.Fatalf("moved off a working direct path: %v", s.history)
	}
	if st := s.b.Status(s.now); st.Threat != 0 || !st.Healthy {
		t.Fatalf("status %+v", st)
	}
}

func TestEscalatesPastBlockedUDP(t *testing.T) {
	s := newSim(t, LadderOrder, nil, "", RungTLS) // all UDP blocked
	s.run(5 * time.Minute)
	if s.active != RungTLS {
		t.Fatalf("did not reach TLS: %v", s.history)
	}
	// Once direct UDP fails, the carriers are raced and TLS, the only one
	// that gets through, wins straight away.
	want := []string{RungDirect, RungTLS}
	if strings.Join(s.history, ",") != strings.Join(want, ",") {
		t.Fatalf("ladder order %v, want %v", s.history, want)
	}
	st := s.b.Status(s.now)
	if st.Threat != 3 || !strings.Contains(st.Assessment, "UDP") || !st.Healthy {
		t.Fatalf("assessment %+v", st)
	}
}

func TestReturnsToDirectWhenUnblocked(t *testing.T) {
	s := newSim(t, LadderOrder, nil, "", RungQUIC)
	s.run(3 * time.Minute)
	if s.active != RungQUIC {
		t.Fatalf("expected QUIC: %v", s.history)
	}
	s.open[RungDirect] = true // the block is lifted
	s.run(15 * time.Minute)
	if s.active != RungDirect {
		t.Fatalf("did not step back down to direct: %v", s.history)
	}
	if st := s.b.Status(s.now); st.Threat != 0 || !st.Healthy || st.Posture != "normal" {
		t.Fatalf("assessment after recovery %+v", st)
	}
}

func TestFailedReturnGoesBackToWorkingRung(t *testing.T) {
	s := newSim(t, LadderOrder, nil, "", RungQUIC)
	s.run(15 * time.Minute) // includes one retry of direct
	if s.active != RungQUIC {
		t.Fatalf("not back on QUIC after a failed retry: %v", s.history)
	}
	for i, h := range s.history[1:] {
		if h == RungHTTP3 || h == RungTLS {
			t.Fatalf("walked down the ladder after a failed retry at step %d: %v", i, s.history)
		}
	}
}

func TestEstablishedRungFailsOver(t *testing.T) {
	s := newSim(t, LadderOrder, nil, "", RungDirect, RungQUIC)
	s.run(5 * time.Minute)
	delete(s.open, RungDirect) // the censor starts blocking mid-session
	s.run(3 * time.Minute)
	if s.active != RungQUIC {
		t.Fatalf("no failover after mid-session block: %v", s.history)
	}
}

func TestRemembersPerNetwork(t *testing.T) {
	mem := memMap{}
	s := newSim(t, LadderOrder, mem, "hotel", RungTLS)
	s.run(10 * time.Minute)
	if len(mem["hotel"]) == 0 {
		t.Fatalf("not remembered: %v", mem)
	}
	again := newSim(t, LadderOrder, mem, "hotel", RungTLS)
	if again.active != RungTLS {
		t.Fatalf("did not start on the remembered rung: %v", again.history)
	}
	again.run(time.Minute)
	if again.active != RungTLS {
		t.Fatalf("left the remembered rung: %v", again.history)
	}
	if st := again.b.Status(again.now); st.Remembered != RungTLS {
		t.Fatalf("status %+v", st)
	}
	home := newSim(t, LadderOrder, mem, "home", RungDirect)
	if home.active != RungDirect {
		t.Fatal("another network inherited the hotel's rung")
	}
}

func TestEverythingBlockedNeverStops(t *testing.T) {
	s := newSim(t, LadderOrder, nil, "")
	s.run(time.Hour)
	if s.active == "" {
		t.Fatal("no rung")
	}
	s.open[RungHTTP3] = true
	s.run(40 * time.Minute)
	if s.active != RungHTTP3 {
		t.Fatalf("did not find the rung that opened: %v", s.history[len(s.history)-5:])
	}
}

func TestOrdersAndRejectsRungs(t *testing.T) {
	b, err := New([]string{"tls", "direct", "quic"}, Config{}, nil, "")
	if err != nil || strings.Join(b.Rungs(), ",") != "direct,quic,tls" {
		t.Fatalf("%v %v", b.Rungs(), err)
	}
	if _, err := New(nil, Config{}, nil, ""); err == nil {
		t.Fatal("empty ladder")
	}
	if _, err := New([]string{"quic", "QUIC"}, Config{}, nil, ""); err == nil {
		t.Fatal("repeated rung")
	}
}

func TestUDPBlockAssessedAndSkippedNextTime(t *testing.T) {
	mem := memMap{}
	s := newSim(t, LadderOrder, mem, "office", RungTLS)
	s.run(6 * time.Minute)
	st := s.b.Status(s.now)
	if st.Active != RungTLS || st.Threat != 3 || st.Posture != "diversity" || len(st.Hypotheses) == 0 || st.Hypotheses[0].Kind != "udp_block" {
		t.Fatalf("status %+v", st)
	}
	// Next connection on the same network: straight to TLS, no probation walk.
	again := newSim(t, LadderOrder, mem, "office", RungTLS)
	again.run(30 * time.Second)
	if strings.Join(again.history, ",") != RungTLS || !again.b.Status(again.now).Healthy {
		t.Fatalf("second visit %v", again.history)
	}
}

func TestBeatsAKillTimerByRotating(t *testing.T) {
	s := newSim(t, LadderOrder, nil, "", RungDirect, RungQUIC, RungHTTP3, RungTLS)
	s.killAfter = 20 * time.Second
	s.run(4 * time.Minute)
	st := s.b.Status(s.now)
	if st.RotateEvery <= 0 || st.RotateEvery >= 20*time.Second || s.rotations == 0 {
		t.Fatalf("no rotation plan: %+v rotations=%d history=%v", st, s.rotations, s.history)
	}
	switchesBefore := len(s.history)
	healthyTicks, ticks := 0, 0
	for end := s.now.Add(5 * time.Minute); s.now.Before(end); ticks++ {
		s.run(2 * time.Second)
		if s.b.Status(s.now).Healthy {
			healthyTicks++
		}
	}
	// At most one cut: the deliberate self-check that confirms the timer.
	if len(s.history) > switchesBefore+1 {
		t.Fatalf("still losing connections despite rotation: %v", s.history[switchesBefore-1:])
	}
	if float64(healthyTicks)/float64(ticks) < 0.8 {
		t.Fatalf("healthy only %d of %d ticks while rotating", healthyTicks, ticks)
	}
	if st := s.b.Status(s.now); st.RotateEvery == 0 {
		t.Fatalf("a real kill timer was dropped by the self-check: %+v", st)
	}
}

func TestLeavesAThrottledTransport(t *testing.T) {
	b, _ := New(LadderOrder[:4], Config{}, nil, "")
	now := time.Unix(1_800_000_000, 0)
	var active string
	apply := func(d Decision) {
		if d.Switch {
			active = d.To
			b.Activated(now)
		}
	}
	apply(b.Start(now))
	rx := uint64(0)
	hs := now
	for i := 0; i < 60; i++ {
		now = now.Add(2 * time.Second)
		rx += 100
		var probes []Probe
		if active == RungDirect {
			probes = []Probe{{RTT: 40 * time.Millisecond, Lost: i%2 == 0}} // half the probes vanish
		} else {
			probes = []Probe{{RTT: 50 * time.Millisecond}}
		}
		apply(b.Observe(Observation{Now: now, LastHandshake: hs, Received: rx, TransportUp: true, Probes: probes}))
	}
	if active == RungDirect {
		t.Fatalf("stayed on a throttled transport: %+v", b.Status(now))
	}
}

func TestPortBlockHopsToASparePort(t *testing.T) {
	b, _ := New(LadderOrder[:4], Config{DirectEndpoints: 3}, nil, "")
	now := time.Unix(1_800_000_000, 0)
	active, port := "", 0
	apply := func(d Decision) {
		if !d.Switch {
			return
		}
		if d.Rotate && d.To == RungDirect {
			port = (port + 1) % 3
		} else if d.To == RungDirect {
			port = 0
		}
		active = d.To
		b.Activated(now)
	}
	apply(b.Start(now))
	rx := uint64(0)
	for i := 0; i < 60; i++ {
		now = now.Add(2 * time.Second)
		if active == RungDirect && port != 0 { // the main port is blocked, spares work
			rx += 100
		}
		apply(b.Observe(Observation{Now: now, LastHandshake: now, Received: rx, TransportUp: true}))
	}
	st := b.Status(now)
	if active != RungDirect || port == 0 || !st.Healthy {
		t.Fatalf("did not settle on a spare port: active=%s port=%d %+v", active, port, st)
	}
	if len(st.Hypotheses) == 0 || st.Hypotheses[0].Kind != "port_block" {
		t.Fatalf("port block not recognised: %+v", st.Hypotheses)
	}
}

func TestRacesCarriersAndAsksForDiagnosis(t *testing.T) {
	b, _ := New(LadderOrder[:4], Config{Rand: func() float64 { return 0.5 }}, nil, "")
	now := time.Unix(1_800_000_000, 0)
	b.Start(now)
	b.Activated(now)
	var d Decision
	for i := 0; i < 15 && !d.Switch; i++ {
		now = now.Add(2 * time.Second)
		d = b.Observe(Observation{Now: now, TransportUp: true})
	}
	if !d.Switch || strings.Join(d.Race, ",") != "quic,http3,tls" || !d.Diagnose {
		t.Fatalf("expected a diagnosed race of the carriers, got %+v", d)
	}
	// Nothing connects: the race reports every entrant failed.
	next := b.RaceResult(now, "", []CarrierCheck{{Rung: "quic", Err: "timeout"}, {Rung: "http3", Err: "timeout"}, {Rung: "tls", Err: "connection reset by peer"}})
	if next.Switch {
		t.Fatalf("all carriers and direct are cooling down; got %+v", next)
	}
	if st := b.Status(now); st.Rungs[1].BackoffUntil == nil || st.Rungs[3].BackoffUntil == nil {
		t.Fatalf("failed entrants not cooled down: %+v", st.Rungs)
	}
}

func TestWarmStandbyIsRandomisedAndFeedsIntelligence(t *testing.T) {
	r := 0.0
	b, _ := New(LadderOrder[:4], Config{Rand: func() float64 { r += 0.37; return r - float64(int(r)) }}, nil, "")
	now := time.Unix(1_800_000_000, 0)
	b.Start(now)
	b.Activated(now)
	rx := uint64(0)
	var at []time.Time
	for i := 0; i < 900; i++ { // 30 minutes
		now = now.Add(2 * time.Second)
		rx += 50
		var standby []CarrierCheck
		d := b.Observe(Observation{Now: now, LastHandshake: now, Received: rx, TransportUp: true, Standby: standby})
		if d.Switch {
			b.Activated(now)
		}
		if d.Standby != "" {
			if d.Standby == RungDirect || d.Standby == b.Status(now).Active {
				t.Fatalf("standby on %s", d.Standby)
			}
			at = append(at, now)
			b.Observe(Observation{Now: now, LastHandshake: now, Received: rx, TransportUp: true, Standby: []CarrierCheck{{Rung: d.Standby, Connected: true}}})
		}
	}
	if len(at) < 4 {
		t.Fatalf("only %d standby checks in 30 minutes", len(at))
	}
	gaps := map[time.Duration]bool{}
	for i := 1; i < len(at); i++ {
		g := at[i].Sub(at[i-1])
		if g < 3*time.Minute || g > 7*time.Minute+2*time.Second {
			t.Fatalf("standby gap %s outside 3–7 min", g)
		}
		gaps[g.Round(10*time.Second)] = true
	}
	if len(gaps) < 2 {
		t.Fatal("standby checks run on a fixed rhythm")
	}
}

func TestRotationHasNoFixedRhythm(t *testing.T) {
	r := 0.0
	s := newSim(t, LadderOrder, nil, "", RungDirect, RungQUIC, RungHTTP3, RungTLS)
	s.b.cfg.Rand = func() float64 { r += 0.29; return r - float64(int(r)) }
	s.killAfter = 30 * time.Second
	s.run(4 * time.Minute)
	var starts []time.Time
	for end := s.now.Add(4 * time.Minute); s.now.Before(end); {
		before := s.rotations
		s.run(2 * time.Second)
		if s.rotations != before {
			starts = append(starts, s.now)
		}
	}
	if len(starts) < 5 {
		t.Fatalf("only %d rotations", len(starts))
	}
	gaps := map[time.Duration]bool{}
	for i := 1; i < len(starts); i++ {
		gaps[starts[i].Sub(starts[i-1])] = true
	}
	if len(gaps) < 3 {
		t.Fatalf("rotation intervals too regular: %v", gaps)
	}
}

func TestSelfCheckDropsAVanishedKillTimer(t *testing.T) {
	s := newSim(t, LadderOrder, nil, "", RungDirect, RungQUIC, RungHTTP3, RungTLS)
	s.killAfter = 20 * time.Second
	s.run(4 * time.Minute)
	if s.b.Status(s.now).RotateEvery == 0 {
		t.Fatal("timer not learned")
	}
	s.killAfter = 0 // the censor stops cutting connections
	s.run(12 * time.Minute)
	if st := s.b.Status(s.now); st.RotateEvery != 0 || !st.Healthy {
		t.Fatalf("still rotating after the timer vanished: %+v", st)
	}
}

func TestOwnNetworkDownIsNotHeldAgainstTransports(t *testing.T) {
	s := newSim(t, LadderOrder, nil, "", RungDirect, RungQUIC, RungHTTP3, RungTLS)
	s.run(time.Minute)
	if s.active != RungDirect {
		t.Fatal("not on direct")
	}
	for i := 0; i < 60; i++ { // two minutes without a network
		s.now = s.now.Add(2 * time.Second)
		s.observe(Observation{Now: s.now, TransportUp: true, NetworkDown: true})
	}
	st := s.b.Status(s.now)
	if st.Rungs[0].Failures != 0 || !strings.Contains(st.Assessment, "own network is down") || st.Threat != 0 {
		t.Fatalf("outage counted against direct: %+v", st)
	}
	s.run(time.Minute)
	if s.active != RungDirect || !s.b.Status(s.now).Healthy {
		t.Fatalf("did not resume on direct: %v", s.history)
	}
}
